import { Select, Space, Tag, Typography } from "antd";
import type { CallerAccess } from "../api/types";

interface CallerSwitcherProps {
  readonly callers: readonly CallerAccess[];
  readonly value: string;
  readonly onChange: (callerId: string) => void;
}

export function CallerSwitcher({
  callers,
  value,
  onChange,
}: CallerSwitcherProps) {
  const active = callers.find((caller) => caller.callerId === value);

  return (
    <section className="caller-switcher" aria-label="Caller 与请求范围">
      <div>
        <Typography.Text className="eyebrow">ACTIVE CALLER</Typography.Text>
        <Select
          aria-label="当前 caller"
          className="caller-select"
          value={value}
          onChange={onChange}
          options={callers.map((caller) => ({
            value: caller.callerId,
            label: caller.displayName,
          }))}
        />
      </div>
      {active ? (
        <div className="scope-line">
          <Typography.Text type="secondary">
            切换后按服务端会话重建请求范围
          </Typography.Text>
          <Space size={[4, 4]} wrap>
            {active.scopes.length > 0 ? (
              active.scopes.map((scope) => (
                <Tag key={scope} className="scope-tag">
                  {scope}
                </Tag>
              ))
            ) : (
              <Tag>无额外 scope</Tag>
            )}
          </Space>
        </div>
      ) : null}
    </section>
  );
}
