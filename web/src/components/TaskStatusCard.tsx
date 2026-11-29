import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  CloseCircleOutlined,
  LoadingOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import {
  Button,
  Descriptions,
  Space,
  Spin,
  Tag,
  Typography,
} from "antd";
import type { TaskStatus, TaskView } from "../api/types";

const statusMeta: Record<
  TaskStatus,
  { label: string; color: string; icon: React.ReactNode }
> = {
  queued: { label: "排队中", color: "default", icon: <ClockIcon /> },
  running: {
    label: "运行中",
    color: "processing",
    icon: <LoadingOutlined />,
  },
  input_required: {
    label: "需要输入",
    color: "gold",
    icon: <WarningOutlined />,
  },
  cancel_requested: {
    label: "取消已请求",
    color: "warning",
    icon: <ClockCircleOutlined />,
  },
  succeeded: {
    label: "已完成",
    color: "success",
    icon: <CheckCircleOutlined />,
  },
  failed: {
    label: "已失败",
    color: "error",
    icon: <CloseCircleOutlined />,
  },
  cancelled: { label: "已取消", color: "default", icon: <CloseCircleOutlined /> },
  outcome_unknown: {
    label: "结果未知",
    color: "volcano",
    icon: <QuestionCircleOutlined />,
  },
};

function ClockIcon() {
  return <Spin size="small" indicator={<LoadingOutlined spin />} />;
}

interface TaskStatusCardProps {
  readonly task: TaskView;
  readonly onReconcile?: () => void;
  readonly reconciling?: boolean;
  readonly auditCaller?: string;
}

export function TaskStatusCard({
  task,
  onReconcile,
  reconciling = false,
}: TaskStatusCardProps) {
  const meta = statusMeta[task.status];
  const unknown = task.status === "outcome_unknown";

  return (
    <section
      className={"common-card task-card" + (unknown ? " task-card-unknown" : "")}
      aria-label="任务状态"
      data-testid="task-status-card"
    >
      <div className="card-heading">
        <span className="card-icon">
          <QuestionCircleOutlined />
        </span>
        <div>
          <Typography.Text className="eyebrow">TASK STATUS</Typography.Text>
          <Typography.Title level={3}>{task.id}</Typography.Title>
        </div>
        <Tag color={meta.color} icon={meta.icon}>
          {meta.label}
        </Tag>
      </div>
      <Typography.Paragraph className="task-summary">
        {task.summary ??
          (unknown
            ? "上游是否执行尚不可确认。系统不会自动重放副作用。"
            : "未提供任务摘要。")}
      </Typography.Paragraph>
      <Descriptions
        size="small"
        column={1}
        items={[
          {
            key: "updated",
            label: "最近更新",
            children: task.updatedAt,
          },
          {
            key: "revision",
            label: "revision",
            children: task.revision ?? "未提供",
          },
          {
            key: "request",
            label: "request ID",
            children: task.requestId ?? "未提供",
          },
        ]}
      />
      {unknown ? (
        <div className="unknown-action">
          <Space wrap>
            <Typography.Text strong>
              专门对账，不自动重试原始操作
            </Typography.Text>
            <Button
              aria-label="开始对账"
              icon={<ReloadOutlined />}
              loading={reconciling}
              onClick={onReconcile}
              type="primary"
            >
              开始对账
            </Button>
          </Space>
        </div>
      ) : null}
    </section>
  );
}
