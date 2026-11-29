import type {
  CallerAccess,
  CommonApi,
  ConnectionTestResult,
  ProblemDetails,
  SecretReference,
  TaskView,
  UiSessionContext,
} from "../api/types";

export interface AppServices {
  loadSession(): Promise<UiSessionContext>;
  createApi(caller: CallerAccess): CommonApi;
}

export interface U01DemoData {
  readonly problem: ProblemDetails;
  readonly task: TaskView;
  readonly secretReference: SecretReference;
  readonly connectionTest?: ConnectionTestResult;
}
