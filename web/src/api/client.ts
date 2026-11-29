import createClient from "openapi-fetch";
import {
  ApiTransportError,
  ProblemDetailsError,
  parseProblemDetails,
} from "./problem";
import type { paths } from "./schema";
import {
  assertConnectionTestResult,
  assertSecretReference,
  assertSessionContext,
  assertTaskView,
  requestScopeForCaller,
  type CallerAccess,
  type CommonApi,
  type RequestScope,
} from "./types";

const CALLER_HEADER = "X-ARS-Caller-Id";

export interface ApiClientOptions {
  readonly baseUrl?: string;
  readonly fetcher?: typeof fetch;
}

function createRawClient(options: ApiClientOptions, callerId?: string) {
  const browserOrigin =
    typeof window === "undefined" ? "http://localhost" : window.location.origin;
  return createClient<paths>({
    baseUrl: options.baseUrl ?? browserOrigin,
    credentials: "include",
    fetch: options.fetcher ?? fetch,
    headers: callerId
      ? {
          [CALLER_HEADER]: callerId,
          Accept: "application/json, application/problem+json",
        }
      : { Accept: "application/json, application/problem+json" },
  });
}

function throwResponseError(
  error: unknown,
  response: Response,
): never {
  throw new ProblemDetailsError(parseProblemDetails(error, response));
}

export async function loadBffSession(
  options: ApiClientOptions = {},
): Promise<ReturnType<typeof assertSessionContext> extends never
  ? never
  : import("./types").UiSessionContext> {
  try {
    const response = await createRawClient(options).GET("/api/v1/ui/session");
    if (response.error || !response.data) {
      throwResponseError(response.error, response.response);
    }
    assertSessionContext(response.data);
    return response.data;
  } catch (error) {
    if (
      error instanceof ProblemDetailsError ||
      error instanceof ApiTransportError
    ) {
      throw error;
    }
    throw new ApiTransportError(false, error);
  }
}

export class ArsApiClient implements CommonApi {
  readonly scope: RequestScope;
  readonly #client: ReturnType<typeof createRawClient>;

  constructor(caller: CallerAccess, options: ApiClientOptions = {}) {
    this.scope = requestScopeForCaller(caller);
    this.#client = createRawClient(options, caller.callerId);
  }

  async getTask(taskId: string, signal?: AbortSignal) {
    try {
      const response = await this.#client.GET("/api/v1/tasks/{taskId}", {
        params: { path: { taskId } },
        signal,
      });
      if (response.error || !response.data) {
        throwResponseError(response.error, response.response);
      }
      assertTaskView(response.data);
      return response.data;
    } catch (error) {
      if (error instanceof ProblemDetailsError) {
        throw error;
      }
      throw new ApiTransportError(false, error);
    }
  }

  async reconcileTask(taskId: string, signal?: AbortSignal) {
    try {
      const response = await this.#client.POST(
        "/api/v1/tasks/{taskId}/reconcile",
        {
          params: { path: { taskId } },
          signal,
        },
      );
      if (response.error || !response.data) {
        throwResponseError(response.error, response.response);
      }
      assertTaskView(response.data);
      return response.data;
    } catch (error) {
      if (error instanceof ProblemDetailsError) {
        throw error;
      }
      throw new ApiTransportError(true, error);
    }
  }

  async writeSecret(
    reference: string,
    value: string,
    signal?: AbortSignal,
  ) {
    try {
      const response = await this.#client.PUT(
        "/api/v1/secrets/{reference}",
        {
          params: { path: { reference } },
          body: { value },
          signal,
        },
      );
      if (response.error || !response.data) {
        if (response.response.status >= 500) {
          throw new ApiTransportError(
            true,
            response.error,
            "secret 写入结果未知。请先对账，不要重试写操作。",
          );
        }
        if (response.response.ok) {
          throw new ProblemDetailsError(
            parseProblemDetails(response.error, response.response),
            true,
          );
        }
        throwResponseError(response.error, response.response);
      }
      try {
        assertSecretReference(response.data);
      } catch (error) {
        if (error instanceof ProblemDetailsError) {
          throw new ProblemDetailsError(error.problem, true);
        }
        throw error;
      }
      return response.data;
    } catch (error) {
      if (
        error instanceof ProblemDetailsError ||
        error instanceof ApiTransportError
      ) {
        throw error;
      }
      throw new ApiTransportError(true, error);
    }
  }

  async testSecretConnection(reference: string, signal?: AbortSignal) {
    try {
      const response = await this.#client.POST(
        "/api/v1/secrets/{reference}/connection-tests",
        {
          params: { path: { reference } },
          signal,
        },
      );
      if (response.error || !response.data) {
        throwResponseError(response.error, response.response);
      }
      assertConnectionTestResult(response.data);
      return response.data;
    } catch (error) {
      if (error instanceof ProblemDetailsError) {
        throw error;
      }
      throw new ApiTransportError(
        false,
        error,
        "连接测试未完成；未修改 secret 引用，可以重新测试。",
      );
    }
  }
}
