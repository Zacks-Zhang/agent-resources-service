import type { ProblemDetails } from "./types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parseProblemDetails(
  payload: unknown,
  response: Response,
): ProblemDetails {
  if (
    isRecord(payload) &&
    typeof payload.type === "string" &&
    typeof payload.title === "string" &&
    typeof payload.status === "number"
  ) {
    return {
      ...payload,
      type: payload.type,
      title: payload.title,
      status: payload.status,
      detail:
        typeof payload.detail === "string" ? payload.detail : undefined,
      instance:
        typeof payload.instance === "string" ? payload.instance : undefined,
      code: typeof payload.code === "string" ? payload.code : undefined,
      requestId:
        typeof payload.requestId === "string"
          ? payload.requestId
          : response.headers.get("request-id") ??
            response.headers.get("x-request-id") ??
            undefined,
    };
  }

  return {
    type: "about:blank",
    title: "请求未完成",
    status: response.status >= 400 ? response.status : 500,
    detail: "服务端返回了无法识别的错误载荷。",
    requestId:
      response.headers.get("request-id") ??
      response.headers.get("x-request-id") ??
      undefined,
  };
}

export class ProblemDetailsError extends Error {
  readonly problem: ProblemDetails;
  readonly outcomeUnknown: boolean;

  constructor(problem: ProblemDetails, outcomeUnknown = false) {
    super(problem.title);
    this.name = "ProblemDetailsError";
    this.problem = problem;
    this.outcomeUnknown = outcomeUnknown;
  }
}

export class ApiTransportError extends Error {
  readonly outcomeUnknown: boolean;

  constructor(
    outcomeUnknown: boolean,
    cause: unknown,
    message?: string,
  ) {
    super(
      message ??
        (outcomeUnknown
          ? "请求结果未知。请先对账，不要重试写操作。"
          : "无法连接 ARS BFF，请检查 Foundation 与会话。"),
    );
    this.name = "ApiTransportError";
    this.outcomeUnknown = outcomeUnknown;
    this.cause = cause;
  }
}

export function isProblemDetailsError(
  error: unknown,
): error is ProblemDetailsError {
  return error instanceof ProblemDetailsError;
}

export function isApiTransportError(
  error: unknown,
): error is ApiTransportError {
  return error instanceof ApiTransportError;
}
