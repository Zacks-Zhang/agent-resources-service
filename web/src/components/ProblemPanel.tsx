import {
  ClockCircleOutlined,
  ExclamationCircleOutlined,
  LinkOutlined,
} from "@ant-design/icons";
import { Alert, Descriptions, Space, Tag, Typography } from "antd";
import type { ProblemDetails } from "../api/types";

interface ProblemPanelProps {
  readonly problem: ProblemDetails;
}

export function ProblemPanel({ problem }: ProblemPanelProps) {
  return (
    <section className="common-card problem-panel" aria-label="RFC 9457 错误">
      <div className="card-heading">
        <span className="card-icon card-icon-error">
          <ExclamationCircleOutlined />
        </span>
        <div>
          <Typography.Text className="eyebrow">RFC 9457 PROBLEM</Typography.Text>
          <Typography.Title level={3}>{problem.title}</Typography.Title>
        </div>
        <Tag color="error">HTTP {problem.status}</Tag>
      </div>
      <Alert
        type={problem.status >= 500 ? "warning" : "error"}
        showIcon
        title={problem.detail ?? "服务端未提供可公开的详情。"}
      />
      <Descriptions
        size="small"
        column={1}
        items={[
          {
            key: "type",
            label: (
              <Space>
                <LinkOutlined />
                type
              </Space>
            ),
            children: problem.type,
          },
          {
            key: "instance",
            label: "instance",
            children: problem.instance ?? "未提供",
          },
          {
            key: "code",
            label: "code",
            children: problem.code ?? "未提供",
          },
          {
            key: "request",
            label: (
              <Space>
                <ClockCircleOutlined />
                request ID
              </Space>
            ),
            children: problem.requestId ?? "未提供",
          },
        ]}
      />
      {problem.status === 401 ? (
        <Typography.Paragraph type="secondary" className="no-margin">
          会话失效。请通过 Foundation BFF 重新完成 SSO；应用不会创建本地身份。
        </Typography.Paragraph>
      ) : null}
    </section>
  );
}
