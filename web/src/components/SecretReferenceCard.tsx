import {
  ApiOutlined,
  EditOutlined,
  KeyOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Button,
  Descriptions,
  Form,
  Input,
  Space,
  Tag,
  Typography,
} from "antd";
import type { InputRef } from "antd";
import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { isApiTransportError, isProblemDetailsError } from "../api/problem";
import type {
  ConnectionTestResult,
  SecretReference,
} from "../api/types";

interface SecretReferenceCardProps {
  readonly initialReference?: SecretReference;
  readonly canWrite: boolean;
  readonly onWrite: (value: string) => Promise<SecretReference>;
  readonly onTestConnection?: () => Promise<ConnectionTestResult>;
}

const outcomeLabels: Record<ConnectionTestResult["outcome"], string> = {
  succeeded: "连接成功（结果已脱敏）",
  authentication_failed: "认证失败；secret 内容未返回",
  unreachable: "上游不可达；secret 内容未返回",
  scope_rejected: "服务端拒绝了所需 scope",
};

export function SecretReferenceCard({
  initialReference,
  canWrite,
  onWrite,
  onTestConnection,
}: SecretReferenceCardProps) {
  const [reference, setReference] = useState(initialReference);
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [writeOutcomeUnknown, setWriteOutcomeUnknown] = useState(false);
  const [writeError, setWriteError] = useState<string | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null);
  const secretInput = useRef<InputRef>(null);

  async function submit() {
    if (
      saving ||
      testing ||
      writeOutcomeUnknown ||
      !canWrite ||
      !reference ||
      value.length === 0
    ) {
      return;
    }
    const submittedValue = value;
    if (secretInput.current?.input) {
      secretInput.current.input.value = "";
      secretInput.current.input.blur();
    }
    flushSync(() => {
      setValue("");
      setSaving(true);
      setWriteError(null);
      setWriteOutcomeUnknown(false);
      setTestResult(null);
      setProbeError(null);
    });
    try {
      const next = await onWrite(submittedValue);
      setReference(next);
      setEditing(false);
    } catch (cause) {
      const unknown =
        (isApiTransportError(cause) && cause.outcomeUnknown === true) ||
        (isProblemDetailsError(cause) && cause.outcomeUnknown === true);
      if (unknown) {
        setWriteOutcomeUnknown(true);
        setEditing(false);
      }
      setWriteError(
        cause instanceof Error ? cause.message : "secret 写入未完成，请先对账。",
      );
    } finally {
      setSaving(false);
    }
  }

  async function probe() {
    if (saving || testing || !onTestConnection) {
      return;
    }
    setTesting(true);
    setProbeError(null);
    try {
      setTestResult(await onTestConnection());
    } catch (cause) {
      setTestResult(null);
      setProbeError(
        isApiTransportError(cause)
          ? "连接测试未完成；未修改 secret 引用，可以重新测试。"
          : cause instanceof Error
            ? cause.message
            : "测试连接未完成。",
      );
    } finally {
      setTesting(false);
    }
  }

  return (
    <section className="common-card secret-card" aria-label="Secret 引用">
      <div className="card-heading">
        <span className="card-icon">
          <KeyOutlined />
        </span>
        <div>
          <Typography.Text className="eyebrow">WRITE-ONLY SECRET</Typography.Text>
          <Typography.Title level={3}>凭据引用</Typography.Title>
        </div>
        <Tag icon={<SafetyCertificateOutlined />}>只写不读</Tag>
      </div>

      <Descriptions
        size="small"
        column={1}
        items={[
          {
            key: "reference",
            label: "reference",
            children: reference?.reference ?? "尚未选择",
          },
          {
            key: "updated",
            label: "更新时间",
            children: reference?.updatedAt ?? "—",
          },
          {
            key: "revision",
            label: "revision",
            children: reference?.revision ?? "—",
          },
        ]}
      />

      {canWrite ? (
        <Space wrap>
          <Button
            icon={<EditOutlined />}
            title={
              reference
                ? "替换已有 reference 的 secret"
                : "U01 只编辑已有 reference；新建由 U04 提供"
            }
            onClick={() => {
              setEditing(true);
              setValue("");
            }}
            disabled={
              saving || testing || writeOutcomeUnknown || !reference
            }
          >
            写入新值
          </Button>
          <Button
            icon={<ApiOutlined />}
            loading={testing}
            onClick={probe}
            disabled={saving || testing || !reference || !onTestConnection}
          >
            测试连接
          </Button>
        </Space>
      ) : (
        <Alert
          type="warning"
          showIcon
          title="当前 caller 没有 secret 写入范围；服务端仍是最终授权边界。"
        />
      )}

      {canWrite && !reference ? (
        <Alert
          type="info"
          showIcon
          title="请先选择已有 secret reference；U01 不创建占位引用。"
        />
      ) : null}

      {editing ? (
        <Form layout="vertical" onFinish={submit} className="secret-form">
          <Form.Item
            label="新 secret 值"
            extra="提交后立即清空；页面与响应都不会包含明文。"
            required
          >
            <Input.Password
              ref={secretInput}
              aria-label="新 secret 值"
              autoComplete="new-password"
              disabled={saving || writeOutcomeUnknown}
              value={value}
              onChange={(event) => setValue(event.target.value)}
            />
          </Form.Item>
          <Space>
            <Button
              type="primary"
              htmlType="submit"
              loading={saving}
              disabled={
                testing || writeOutcomeUnknown || value.length === 0
              }
            >
              保存引用
            </Button>
            <Button
              onClick={() => {
                setEditing(false);
                setValue("");
              }}
              disabled={saving}
            >
              取消
            </Button>
          </Space>
        </Form>
      ) : null}

      {testResult ? (
        <Alert
          className="redacted-result"
          type={testResult.outcome === "succeeded" ? "success" : "warning"}
          showIcon
          title={outcomeLabels[testResult.outcome]}
          description={
            testResult.provider +
            " · " +
            testResult.checkedAt +
            " · request " +
            testResult.requestId
          }
        />
      ) : null}
      {writeOutcomeUnknown ? (
        <Alert
          type="warning"
          showIcon
          title="写入结果未知，已禁止再次提交。"
          description="请先完成对账；可切换 caller 或重新加载会话后继续。"
        />
      ) : null}
      {writeError ? <Alert type="error" showIcon title={writeError} /> : null}
      {probeError ? <Alert type="error" showIcon title={probeError} /> : null}
    </section>
  );
}
