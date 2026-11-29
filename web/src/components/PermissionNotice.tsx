import { LockOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import { Alert, Tag } from "antd";

interface PermissionNoticeProps {
  readonly requiredScope: string;
  readonly scopes: readonly string[];
  readonly actionLabel: string;
}

export function PermissionNotice({
  requiredScope,
  scopes,
  actionLabel,
}: PermissionNoticeProps) {
  const available = scopes.includes(requiredScope);
  return (
    <div className="permission-notice" data-testid="permission-notice">
      <div className="permission-heading">
        {available ? <SafetyCertificateOutlined /> : <LockOutlined />}
        <strong>{available ? actionLabel + " 可用" : actionLabel + " 不可用"}</strong>
        <Tag>{requiredScope}</Tag>
      </div>
      <Alert
        type={available ? "success" : "warning"}
        showIcon
        title={
          available
            ? "当前会话声明此范围；实际写操作仍由 BFF、CallerScope 与 RLS 重新授权。"
            : "界面隐藏或禁用不是安全边界；服务端会拒绝越权请求。"
        }
      />
    </div>
  );
}
