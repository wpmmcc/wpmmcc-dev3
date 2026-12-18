import { useEffect, useState } from "react";
import { Building2 } from "lucide-react";
import { apiRequest, type PortalOrgItem } from "../api";

interface Props {
  apiBase: string;
  token: string | null;
}

export default function OrganizationsPanel({ apiBase, token }: Props) {
  const [lookup, setLookup] = useState<{ apiBase: string; token: string } | null>(null);
  const requested = lookup !== null && lookup.apiBase === apiBase && lookup.token === token;
  useEffect(() => { setLookup(null); }, [apiBase, token]);

  return (
    <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 text-sm" data-testid="organizations-panel">
      <h2 className="flex items-center gap-2 font-semibold">
        <Building2 className="h-4 w-4" />旧版官网组织记录（只读）
      </h2>
      <p>组织成员请在桌面端输入组织后台地址，用组织独立账号登录。官网购买账号不授予组织权限。</p>
      <p>旧记录不会自动绑定同名账号。迁移前须由原资产负责人和目标组织管理员核对归属。</p>
      {!token ? <p>查询旧记录需要登录原官网账号。</p> : requested ? (
        <LegacyRecords apiBase={apiBase} token={token} />
      ) : (
        <button type="button" className="rounded border px-3 py-2" onClick={() => setLookup({ apiBase, token })}>
          查询旧版组织记录
        </button>
      )}
    </section>
  );
}

function LegacyRecords({ apiBase, token }: { apiBase: string; token: string }) {
  const [records, setRecords] = useState<PortalOrgItem[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    apiRequest<{ organizations: PortalOrgItem[] }>(apiBase, "/v1/organizations", token)
      .then(({ organizations }) => {
        if (!active) return;
        if (Array.isArray(organizations)) setRecords(organizations);
        else setFailed(true);
      })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [apiBase, token, revision]);

  return (
    <div aria-live="polite" className="space-y-2">
      {failed ? <p>旧版记录查询失败，请稍后重试。</p> : !records ? <p>正在查询…</p> :
        records.length === 0 ? <p>未找到旧版组织记录。</p> : (
          <ul>{records.map((org) => (
            <li className="border-t py-2" key={org.org_id}>
              {org.name} · <code>{org.org_id}</code> · 旧版角色：{org.my_role} · {org.member_count} 名成员
            </li>
          ))}</ul>
        )}
      <button type="button" disabled={!failed && records === null} onClick={() => {
        setRecords(null);
        setFailed(false);
        setRevision((value) => value + 1);
      }}>重新查询</button>
    </div>
  );
}
