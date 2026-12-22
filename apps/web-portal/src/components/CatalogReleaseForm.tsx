import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { CheckCircle2, X } from "lucide-react";
import type { CatalogReleaseContent, CatalogReviewPoolItem } from "../api";
import { CATALOG_TAXONOMY } from "../catalogTaxonomy";

interface Props {
  item: CatalogReviewPoolItem;
  busy: boolean;
  publishesDirectly: boolean;
  onSubmit: (content: CatalogReleaseContent) => void;
  onCancel: () => void;
}

const INPUT = "w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs";
const MAX_TAGS = 6;

function Field({ label, hint, wide, children }: { label: string; hint?: string; wide?: boolean; children: ReactNode }) {
  return (
    <label className={`block space-y-1 ${wide ? "sm:col-span-2" : ""}`}>
      <span className="text-[11px] font-semibold text-slate-700">{label}</span>
      {children}
      {hint && <span className="block text-[10px] text-slate-500">{hint}</span>}
    </label>
  );
}

function installHint(kind: string): string {
  if (kind === "mcp_http") return "填写 https:// 服务端点。";
  if (kind === "mcp_stdio") return "客户端直接启动这条命令，不经过 Shell；不能含管道、重定向或占位括号。";
  return "填写用户能照着执行的真实命令。";
}

export default function CatalogReleaseForm({ item, busy, publishesDirectly, onSubmit, onCancel }: Props) {
  const isOss = item.source === "oss";
  const checkedLicense = item.audit?.license_checked ?? "";
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [primary, setPrimary] = useState("");
  const [subcategory, setSubcategory] = useState("");
  const [tags, setTags] = useState<string[]>([]);
  const [tagQuery, setTagQuery] = useState("");
  const [license, setLicense] = useState(checkedLicense in CATALOG_TAXONOMY.licenses ? checkedLicense : "");
  const [sourceUrl, setSourceUrl] = useState(item.canonical_url ?? "");
  const [reviewNote, setReviewNote] = useState("");
  const [form, setForm] = useState("deployable_service");
  const [tier, setTier] = useState("L2");
  const [lang, setLang] = useState("");
  const [homepage, setHomepage] = useState("");
  const [preset, setPreset] = useState("");
  const [port, setPort] = useState("");
  const [healthPath, setHealthPath] = useState("");
  const [publisher, setPublisher] = useState("");
  const [sourceTier, setSourceTier] = useState("official_curated");
  const [installCmd, setInstallCmd] = useState("");
  const [agents, setAgents] = useState<string[]>([]);

  const subcategories = CATALOG_TAXONOMY.subcategories.filter((s) => s.primary === primary);
  const matchingTags = useMemo(() => {
    const q = tagQuery.trim().toLowerCase();
    return CATALOG_TAXONOMY.tags.filter(
      (t) =>
        !tags.includes(t.id) &&
        (!q || [t.id, t.label, ...t.synonyms].some((text) => text.toLowerCase().includes(q)))
    );
  }, [tagQuery, tags]);

  const isTool = form === "cli_desktop_tool";
  const needsRuntime = form === "deployable_service";
  const descriptionLength = [...description.trim()].length;
  const missing = [
    !name.trim() && "名称",
    (descriptionLength < 15 || descriptionLength > 100) && "简介（15–100 字）",
    !primary && "一级分类",
    !subcategory && "子分类",
    tags.length === 0 && "标签",
    !license && "许可证",
    !sourceUrl.trim() && "来源地址",
    isOss && !lang.trim() && "主要语言",
    isOss && needsRuntime && !preset && "运行环境",
    isOss && needsRuntime && !port && "默认端口",
    isOss && needsRuntime && !healthPath.trim() && "健康检查路径",
    !isOss && !publisher.trim() && "发布者",
    !isOss && !installCmd.trim() && "安装方式",
    !isOss && agents.length === 0 && "适用 Agent",
  ].filter((text): text is string => Boolean(text));

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const common = {
      name: name.trim(),
      description: description.trim(),
      primary_category: primary,
      subcategory,
      tags,
      license,
      source_url: sourceUrl.trim(),
      review_note: reviewNote.trim() || undefined,
      require_complete: true,
    };
    onSubmit(
      isOss
        ? {
            ...common,
            delivery_form: form,
            tier,
            lang: lang.trim(),
            homepage: homepage.trim() || undefined,
            recommended_preset: isTool ? undefined : preset || undefined,
            default_port: isTool || !port ? undefined : Number(port),
            health_path: isTool ? undefined : healthPath.trim() || undefined,
          }
        : {
            ...common,
            publisher: publisher.trim(),
            source_tier: sourceTier,
            install_cmd: installCmd.trim(),
            compatible_agents: agents,
          }
    );
  };

  return (
    <form
      data-testid="admin-catalog-release-form"
      onSubmit={submit}
      className="space-y-3 rounded-xl border border-indigo-200 bg-white p-4"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h4 className="text-sm font-bold text-slate-900">
            审核 {item.name}
            <span className="ml-2 font-mono text-[10px] font-normal text-slate-500">
              {item.source}#{item.ordinal}
            </span>
          </h4>
          <p className="mt-0.5 text-[11px] text-slate-600">
            以下内容会原样显示给用户。请对照上游说明填写，拿不准的条目先搁置。
          </p>
        </div>
        <button type="button" aria-label="关闭审核表单" onClick={onCancel} className="rounded p-1 text-slate-500 hover:bg-slate-100">
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="名称" hint="用户看得懂的名字，不写仓库路径和“官方”字样。">
          <input data-testid="release-name" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} className={INPUT} />
        </Field>
        <Field label="来源地址" hint="须在原仓库内；Skill 和插件填到具体目录，并保留大小写。">
          <input value={sourceUrl} onChange={(e) => setSourceUrl(e.target.value)} className={`${INPUT} font-mono`} />
        </Field>
        <Field label={`简介（${descriptionLength}/100）`} hint="一句话说清做什么、给谁用，以句号结尾。" wide>
          <textarea
            data-testid="release-description"
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value.replace(/\n/g, ""))}
            className={INPUT}
          />
        </Field>
        <Field label="一级分类">
          <select
            data-testid="release-primary"
            value={primary}
            onChange={(e) => {
              setPrimary(e.target.value);
              setSubcategory("");
            }}
            className={INPUT}
          >
            <option value="">请选择</option>
            {CATALOG_TAXONOMY.primary_categories.map((c) => (
              <option key={c.id} value={c.id}>{c.label}</option>
            ))}
          </select>
        </Field>
        <Field label="子分类">
          <select
            data-testid="release-subcategory"
            value={subcategory}
            disabled={!primary}
            onChange={(e) => setSubcategory(e.target.value)}
            className={INPUT}
          >
            <option value="">请选择</option>
            {subcategories.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </select>
        </Field>
        <div className="space-y-1.5 sm:col-span-2">
          <div className="text-[11px] font-semibold text-slate-700">标签（{tags.length}/{MAX_TAGS}）</div>
          {tags.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {tags.map((id) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTags(tags.filter((t) => t !== id))}
                  className="inline-flex items-center gap-1 rounded-full bg-indigo-600 px-2 py-0.5 text-[11px] text-white"
                >
                  {CATALOG_TAXONOMY.tags.find((t) => t.id === id)?.label}
                  <X className="h-3 w-3" />
                </button>
              ))}
            </div>
          )}
          <input
            data-testid="release-tag-search"
            aria-label="搜索标签"
            value={tagQuery}
            onChange={(e) => setTagQuery(e.target.value)}
            placeholder="搜索标签，如 数据库、k8s"
            className={INPUT}
          />
          <div className="flex max-h-24 flex-wrap gap-1.5 overflow-y-auto">
            {matchingTags.map((t) => (
              <button
                key={t.id}
                type="button"
                data-testid={`release-tag-${t.id}`}
                disabled={tags.length >= MAX_TAGS}
                onClick={() => setTags([...tags, t.id])}
                className="rounded-full border border-slate-200 px-2 py-0.5 text-[11px] text-slate-700 hover:border-indigo-400 disabled:opacity-40"
              >
                {t.label}
              </button>
            ))}
            {matchingTags.length === 0 && <span className="text-[11px] text-slate-500">标签字典中没有其他匹配项。</span>}
          </div>
        </div>
        <Field
          label="许可证"
          hint={checkedLicense ? `一审查到 ${checkedLicense}；GPL 系列须核对 -only 或 -or-later。` : "请核对上游许可证原文。"}
        >
          <select data-testid="release-license" value={license} onChange={(e) => setLicense(e.target.value)} className={INPUT}>
            <option value="">请选择</option>
            {Object.keys(CATALOG_TAXONOMY.licenses).map((id) => (
              <option key={id} value={id}>{id}</option>
            ))}
          </select>
        </Field>

        {isOss ? (
          <>
            <Field label="主要语言">
              <input data-testid="release-lang" value={lang} onChange={(e) => setLang(e.target.value)} placeholder="TypeScript" className={INPUT} />
            </Field>
            <Field label="交付形态">
              <select
                data-testid="release-form"
                value={form}
                onChange={(e) => {
                  setForm(e.target.value);
                  setTier(e.target.value === "dev_framework_starter" ? "L3" : "L2");
                }}
                className={INPUT}
              >
                {CATALOG_TAXONOMY.oss_delivery_forms.map((f) => (
                  <option key={f.id} value={f.id}>{f.label}</option>
                ))}
              </select>
            </Field>
            <Field label="部署档位">
              <select value={tier} onChange={(e) => setTier(e.target.value)} className={INPUT}>
                {CATALOG_TAXONOMY.oss_tiers
                  .filter((t) => t.id !== "L1" || needsRuntime)
                  .map((t) => (
                    <option key={t.id} value={t.id}>{t.label}</option>
                  ))}
              </select>
            </Field>
            {!isTool && (
              <>
                <Field label={needsRuntime ? "运行环境" : "运行环境（可选）"}>
                  <select data-testid="release-preset" value={preset} onChange={(e) => setPreset(e.target.value)} className={INPUT}>
                    <option value="">请选择</option>
                    {CATALOG_TAXONOMY.oss_recommended_presets.map((p) => (
                      <option key={p} value={p}>{p}</option>
                    ))}
                  </select>
                </Field>
                <Field label={needsRuntime ? "默认端口" : "默认端口（可选）"}>
                  <input
                    data-testid="release-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className={INPUT}
                  />
                </Field>
                <Field label={needsRuntime ? "健康检查路径" : "健康检查路径（可选）"} hint="没有专用路径时填 /">
                  <input data-testid="release-health" value={healthPath} onChange={(e) => setHealthPath(e.target.value)} placeholder="/healthz" className={`${INPUT} font-mono`} />
                </Field>
              </>
            )}
            <Field label="官网（可选）">
              <input type="url" value={homepage} onChange={(e) => setHomepage(e.target.value)} placeholder="https://" className={INPUT} />
            </Field>
          </>
        ) : (
          <>
            <Field label="发布者" hint="填维护它的组织名称。">
              <input data-testid="release-publisher" value={publisher} maxLength={60} onChange={(e) => setPublisher(e.target.value)} className={INPUT} />
            </Field>
            <Field label="维护方">
              <select value={sourceTier} onChange={(e) => setSourceTier(e.target.value)} className={INPUT}>
                <option value="official_curated">社区维护，平台审核</option>
                <option value="official_vendor">产品厂商自己维护</option>
              </select>
            </Field>
            <Field label="安装方式" hint={installHint(item.kind)}>
              <input data-testid="release-install" value={installCmd} onChange={(e) => setInstallCmd(e.target.value)} className={`${INPUT} font-mono`} />
            </Field>
            <fieldset className="space-y-1 sm:col-span-2">
              <legend className="text-[11px] font-semibold text-slate-700">适用 Agent</legend>
              <div className="flex flex-wrap gap-x-3 gap-y-1.5">
                {CATALOG_TAXONOMY.compatible_agents.map((agent) => (
                  <label key={agent} className="inline-flex items-center gap-1 text-[11px] text-slate-700">
                    <input
                      type="checkbox"
                      checked={agents.includes(agent)}
                      onChange={(e) => setAgents(e.target.checked ? [...agents, agent] : agents.filter((a) => a !== agent))}
                    />
                    {agent}
                  </label>
                ))}
              </div>
            </fieldset>
          </>
        )}
        <Field label="审核说明（可选）" hint="只写入操作记录，不对外显示。" wide>
          <input value={reviewNote} maxLength={500} onChange={(e) => setReviewNote(e.target.value)} className={INPUT} />
        </Field>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3">
        <span data-testid="release-missing" className="text-[11px] text-slate-600">
          {missing.length > 0 ? `还需填写：${missing.join("、")}` : "资料已填全，提交后由服务端再次校验。"}
        </span>
        <button
          type="submit"
          data-testid="release-submit"
          disabled={busy || missing.length > 0}
          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-40"
        >
          <CheckCircle2 className="h-3.5 w-3.5" />
          {publishesDirectly ? "通过并直接上架" : "审核通过，转待发布"}
        </button>
      </div>
    </form>
  );
}
