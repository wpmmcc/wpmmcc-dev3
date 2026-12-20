import { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  Copy,
  Mail,
  PlusCircle,
  RefreshCw,
  Share2,
  UserMinus,
  Users,
  X,
} from "lucide-react";
import {
  acceptSharedProjectInvitation,
  apiRequest,
  declineSharedProjectInvitation,
  fetchMyInvitations,
  fetchProjectInvitations,
  fetchSharedProjectMembers,
  inviteSharedProjectMember,
  leaveSharedProject,
  PROJECT_PERMISSION_META,
  removeSharedProjectMember,
  revokeSharedProjectInvitation,
  transferSharedProjectOwnership,
  updateSharedProjectMemberPermissions,
  type PortalMe,
  type ProjectPermissionId,
  type PortalSharedProject,
  type SharedProjectInvitationItem,
  type SharedProjectMemberItem,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  getSessionSignal: (token: string, apiBase: string) => AbortSignal;
  me: PortalMe | null;
  sharedProjects: PortalSharedProject[];
  onRefreshProjects: () => Promise<void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

type MemberAction =
  | { kind: "leave"; projectId: string }
  | { kind: "transfer" | "remove"; projectId: string; member: SharedProjectMemberItem };

interface MemberList {
  projectId: string;
  signal: AbortSignal;
  members: SharedProjectMemberItem[];
  invitations: SharedProjectInvitationItem[];
}

export default function SharedProjectsPanel({
  apiBase,
  token,
  getSessionSignal,
  me,
  sharedProjects,
  onRefreshProjects,
  onNotify,
}: Props) {
  const [sharedName, setSharedName] = useState("");
  const [selectedSharedId, setSelectedSharedId] = useState("");
  const [inviteMemberEmail, setInviteMemberEmail] = useState("");
  const [busyCreate, setBusyCreate] = useState(false);
  const [busyInvite, setBusyInvite] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [managingProjectId, setManagingProjectId] = useState<string | null>(null);
  const [memberList, setMemberList] = useState<MemberList | null>(null);
  const [loadingMembers, setLoadingMembers] = useState(false);
  const [savingPermUserId, setSavingPermUserId] = useState<string | null>(null);
  const memberLoadVersion = useRef(0);
  const [confirmAction, setConfirmAction] = useState<MemberAction | null>(null);
  const memberActionLock = useRef(false);
  const [savingMemberAction, setSavingMemberAction] = useState(false);
  const [revokingInvitationId, setRevokingInvitationId] = useState<string | null>(null);

  // K29: Incoming invitations inbox ("我的协作邀请")
  const [myInvitations, setMyInvitations] = useState<SharedProjectInvitationItem[]>([]);
  const [loadingMyInvitations, setLoadingMyInvitations] = useState(false);
  const [respondingInvitationId, setRespondingInvitationId] = useState<string | null>(null);
  const inboxRequest = useRef<AbortController | null>(null);

  const effectiveProjectId =
    selectedSharedId.trim() || sharedProjects[0]?.shared_project_id || "";

  const managedProject =
    sharedProjects.find((p) => p.shared_project_id === managingProjectId) ?? null;
  const currentList =
    memberList && !memberList.signal.aborted && memberList.projectId === managingProjectId
      ? memberList
      : null;
  const members = currentList?.members ?? [];
  const memberRole = members.find((member) => member.user_id === me?.user_id)?.role;
  const isOwner = memberRole === "owner";
  const memberControlsBusy = savingMemberAction || savingPermUserId !== null || busyInvite || revokingInvitationId !== null;
  const confirmation = confirmAction?.projectId === managingProjectId && currentList
    ? confirmAction
    : null;

  const loadMyInvitations = useCallback(async () => {
    if (!token) {
      return;
    }
    const sessionSignal = getSessionSignal(token, apiBase);
    if (sessionSignal.aborted) return;
    inboxRequest.current?.abort();
    const request = new AbortController();
    inboxRequest.current = request;
    const abort = () => request.abort();
    sessionSignal.addEventListener("abort", abort, { once: true });
    setLoadingMyInvitations(true);
    try {
      const items = await fetchMyInvitations(apiBase, token, request.signal);
      if (!request.signal.aborted) setMyInvitations(items);
    } catch (err) {
      if (request.signal.aborted) return;
      onNotify(
        err instanceof Error ? `加载我的协作邀请失败：${err.message}` : "加载我的协作邀请失败",
        "error"
      );
    } finally {
      sessionSignal.removeEventListener("abort", abort);
      if (inboxRequest.current === request) {
        inboxRequest.current = null;
        setLoadingMyInvitations(false);
      }
    }
  }, [apiBase, getSessionSignal, onNotify, token]);

  useEffect(() => {
    setMyInvitations([]);
    void loadMyInvitations();
    return () => {
      inboxRequest.current?.abort();
      inboxRequest.current = null;
    };
  }, [loadMyInvitations]);


  const handleToggleMemberPerm = async (
    projectId: string,
    member: SharedProjectMemberItem,
    perm: ProjectPermissionId
  ) => {
    if (!token) return;
    const current = (member.permissions && member.permissions.length > 0
      ? member.permissions
      : ["dev", "preview"]) as ProjectPermissionId[];
    const next = current.includes(perm)
      ? current.filter((p) => p !== perm)
      : [...current, perm];
    if (next.length === 0) {
      onNotify("每位项目成员至少需保留 1 项权限模块", "info");
      return;
    }
    setSavingPermUserId(member.user_id);
    try {
      const resp = await updateSharedProjectMemberPermissions(
        apiBase,
        token,
        projectId,
        member.user_id,
        next
      );
      setMemberList((prev) =>
        prev && prev.projectId === projectId
          ? {
              ...prev,
              members: prev.members.map((m) =>
                m.user_id === member.user_id ? { ...m, permissions: resp.permissions } : m
              ),
            }
          : prev
      );
      onNotify(`已更新成员 ${member.email || member.user_id} 的项目权限（${resp.permissions.join(", ")}）`, "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "更新成员权限失败", "error");
    } finally {
      setSavingPermUserId(null);
    }
  };

  const loadProjectMembers = async (projectId: string) => {
    if (!token) {
      onNotify("请先登录账号后再查看共享项目成员。", "error");
      return;
    }
    const signal = getSessionSignal(token, apiBase);
    if (signal.aborted) return;
    const version = ++memberLoadVersion.current;
    const isCurrent = () => !signal.aborted && memberLoadVersion.current === version;
    setConfirmAction(null);
    setMemberList(null);
    setLoadingMembers(true);
    try {
      const resp = await fetchSharedProjectMembers(apiBase, token, projectId, signal);
      if (!isCurrent()) return;
      let invitations: SharedProjectInvitationItem[] = [];
      if (resp.members.some((member) => member.user_id === me?.user_id && member.role === "owner")) {
        try {
          invitations = await fetchProjectInvitations(apiBase, token, projectId, signal);
        } catch (err) {
          if (isCurrent()) {
            onNotify(err instanceof Error ? `加载已发邀请失败：${err.message}` : "加载已发邀请失败", "error");
          }
        }
      }
      if (isCurrent()) setMemberList({ projectId, signal, members: resp.members, invitations });
    } catch (err) {
      if (!isCurrent()) return;
      onNotify(
        err instanceof Error ? "加载共享项目成员列表失败：" + err.message : "加载共享项目成员列表失败",
        "error"
      );
    } finally {
      if (memberLoadVersion.current === version) setLoadingMembers(false);
    }
  };

  const handleAcceptInvitation = async (inv: SharedProjectInvitationItem) => {
    if (!token) return;
    setRespondingInvitationId(inv.invitation_id);
    try {
      const resp = await acceptSharedProjectInvitation(
        apiBase,
        token,
        inv.invitation_id
      );
      onNotify(
        `已接受协作邀请并加入共享项目 ${inv.project_name} (${resp.shared_project_id})。`,
        "success"
      );
      await Promise.all([loadMyInvitations(), onRefreshProjects()]);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "接受协作邀请失败", "error");
    } finally {
      setRespondingInvitationId(null);
    }
  };

  const handleDeclineInvitation = async (inv: SharedProjectInvitationItem) => {
    if (!token) return;
    setRespondingInvitationId(inv.invitation_id);
    try {
      await declineSharedProjectInvitation(apiBase, token, inv.invitation_id);
      onNotify(
        `已拒绝共享项目 ${inv.project_name} (${inv.shared_project_id}) 的协作邀请。`,
        "info"
      );
      await loadMyInvitations();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "拒绝协作邀请失败", "error");
    } finally {
      setRespondingInvitationId(null);
    }
  };

  const handleRevokeSentInvitation = async (
    projectId: string,
    inv: SharedProjectInvitationItem
  ) => {
    if (!token) return;
    setRevokingInvitationId(inv.invitation_id);
    try {
      await revokeSharedProjectInvitation(
        apiBase,
        token,
        projectId,
        inv.invitation_id
      );
      onNotify(`已撤回发往 ${inv.invitee_email} 的协作邀请。`, "info");
      await loadProjectMembers(projectId);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "撤回协作邀请失败", "error");
    } finally {
      setRevokingInvitationId(null);
    }
  };

  const handleToggleManageMembers = async (sp: PortalSharedProject) => {
    const projectId = sp.shared_project_id;
    if (managingProjectId === projectId) {
      closeMemberList();
      return;
    }
    setSelectedSharedId(projectId);
    setManagingProjectId(projectId);
    await loadProjectMembers(projectId);
  };

  const closeMemberList = () => {
    memberLoadVersion.current += 1;
    setManagingProjectId(null);
    setMemberList(null);
    setLoadingMembers(false);
    setConfirmAction(null);
  };

  const handleConfirmMemberAction = async () => {
    if (!confirmation || !token || memberControlsBusy || memberActionLock.current) return;
    const { projectId, kind } = confirmation;
    const signal = getSessionSignal(token, apiBase);
    if (signal.aborted) return;
    if (kind === "leave" ? memberRole !== "collaborator" : !isOwner) return;
    memberActionLock.current = true;
    setSavingMemberAction(true);
    try {
      if (kind === "leave") {
        await leaveSharedProject(apiBase, token, projectId, signal);
      } else if (kind === "transfer") {
        await transferSharedProjectOwnership(apiBase, token, projectId, confirmation.member.user_id, signal);
      } else {
        await removeSharedProjectMember(apiBase, token, projectId, confirmation.member.user_id, signal);
      }
      if (signal.aborted) return;
      setConfirmAction(null);
      if (kind === "leave") {
        closeMemberList();
        setSelectedSharedId((id) => id === projectId ? "" : id);
      }
      const message = kind === "transfer"
        ? "已转移项目所有权；您现在是协作者。"
        : kind === "leave" ? "已退出共享项目。" : "已移除项目成员。";
      onNotify(`${message} 留在项目中的成员下次同步时需要更新密钥。`, "success");
      await Promise.all([
        kind === "leave" ? undefined : loadProjectMembers(projectId),
        onRefreshProjects(),
      ]);
    } catch (err) {
      if (signal.aborted) return;
      await loadProjectMembers(projectId);
      if (!signal.aborted) onNotify(err instanceof Error ? err.message : "更新共享项目成员失败", "error");
    } finally {
      memberActionLock.current = false;
      setSavingMemberAction(false);
    }
  };

  const handleCreateShared = async () => {
    if (!token) {
      onNotify("请先登录原官网账号使用旧版共享项目。", "error");
      return;
    }
    if (!sharedName.trim()) {
      onNotify("共享项目名称不能为空。", "error");
      return;
    }
    setBusyCreate(true);
    try {
      const resp = await apiRequest<{
        ok: boolean;
        shared_project_id: string;
        name: string;
        max_members: number;
        org_id?: string | null;
      }>(apiBase, "/v1/shared-projects", token, {
        method: "POST",
        body: JSON.stringify({
          name: sharedName.trim(),
        }),
      });
      setSelectedSharedId(resp.shared_project_id);
      onNotify(
        `已创建共享协同项目 ${resp.shared_project_id}${
          resp.org_id ? `（组织 ${resp.org_id}）` : ""
        }`,
        "success"
      );
      await onRefreshProjects();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "创建共享项目失败", "error");
    } finally {
      setBusyCreate(false);
    }
  };

  const handleSendInvitation = async () => {
    if (!token) {
      onNotify("请先登录账号后再发送共享项目协作邀请。", "error");
      return;
    }
    if (!effectiveProjectId || !inviteMemberEmail.trim()) {
      onNotify("请选择共享项目并输入受邀付费成员邮箱或 usr_ ID。", "error");
      return;
    }
    setBusyInvite(true);
    try {
      const resp = await inviteSharedProjectMember(
        apiBase,
        token,
        effectiveProjectId,
        inviteMemberEmail.trim()
      );
      setInviteMemberEmail("");
      onNotify(
        resp.message ||
          "如果该邮箱满足协作条件，邀请已发送至对方收件箱。",
        "success"
      );
      if (managingProjectId === effectiveProjectId) {
        await loadProjectMembers(effectiveProjectId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "发送协作邀请失败", "error");
    } finally {
      setBusyInvite(false);
    }
  };

  const copyProjectId = async (projectId: string) => {
    try {
      await navigator.clipboard.writeText(projectId);
      setCopiedId(projectId);
      setTimeout(() => setCopiedId((prev) => (prev === projectId ? null : prev)), 1800);
      onNotify(`已复制共享项目 ID：${projectId}，可直接在桌面端配对使用。`, "info");
    } catch {
      onNotify("剪贴板写入受限，请手动复制共享项目 ID。", "info");
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <Share2 className="h-4 w-4 text-amber-600" />
            <span>旧版官网共享项目（历史兼容留存视图）</span>
            <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
              Legacy Compatibility View
            </span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-500">
            本面板仅用于存量历史官网共享项目兼容维护；团队企业研发协作请使用自托管独立组织后台（org-server，按节点授权不限成员人数）。此处的历史记录与邀请不会创建独立组织后台成员或节点授权。
          </p>
        </div>
        {me && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-700">
            历史存量共享项目：{me.shared_projects_count} 项
          </div>
        )}
      </div>

      {/* Create & Invite Controls */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 p-3">
          <input
            value={sharedName}
            onChange={(e) => setSharedName(e.target.value)}
            placeholder="输入历史兼容共享项目名称"
            className="min-w-44 flex-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5"
          />
          <button
            type="button"
            disabled={busyCreate}
            onClick={() => void handleCreateShared()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <PlusCircle className="h-3.5 w-3.5" />
            {busyCreate ? "创建中..." : "创建兼容共享项目"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 p-3">
          <input
            value={effectiveProjectId}
            onChange={(e) => setSelectedSharedId(e.target.value)}
            placeholder="共享项目 ID (shr_...)"
            className="w-36 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
          />
          <input
            value={inviteMemberEmail}
            onChange={(e) => setInviteMemberEmail(e.target.value)}
            placeholder="受邀历史协作成员邮箱或 usr_ ID"
            className="min-w-40 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          />
          <button
            type="button"
            disabled={memberControlsBusy || confirmation !== null}
            onClick={() => void handleSendInvitation()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
          >
            <Mail className="h-3.5 w-3.5" />
            {busyInvite ? "发送邀请中..." : "发送协作邀请"}
          </button>
        </div>
      </div>

      {/* K29: Incoming Invitations Inbox ("我的协作邀请") */}
      {token && (
        <div
          data-testid="my-invitations-inbox"
          className="space-y-2.5 rounded-xl border border-indigo-200/80 bg-indigo-50/40 p-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <Mail className="h-4 w-4 text-indigo-600" />
              <span>我的协作邀请</span>
              {myInvitations.filter((i) => i.status === "pending").length > 0 && (
                <span className="rounded-full bg-indigo-600 px-2 py-0.5 text-[10px] font-semibold text-white">
                  {myInvitations.filter((i) => i.status === "pending").length} 待处理
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={loadingMyInvitations}
              onClick={() => void loadMyInvitations()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3 w-3 ${loadingMyInvitations ? "animate-spin" : ""}`}
              />
              刷新邀请
            </button>
          </div>
          {myInvitations.length === 0 ? (
            <p className="text-[11px] text-slate-500">
              {loadingMyInvitations
                ? "正在加载协作邀请收件箱..."
                : "暂无收到的共享项目协作邀请；所有协作加入均需经您在此显式同意。"}
            </p>
          ) : (
            <div className="space-y-2">
              {myInvitations.map((inv) => {
                const isPending = inv.status === "pending";
                const isBusy = respondingInvitationId === inv.invitation_id;
                return (
                  <div
                    key={inv.invitation_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900">
                          {inv.project_name}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          {inv.shared_project_id}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            inv.status === "pending"
                              ? "bg-amber-100 text-amber-800"
                              : inv.status === "accepted"
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-100 text-slate-600"
                          }`}
                        >
                          {inv.status}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500">
                        邀请人：{inv.inviter_email || inv.inviter_user_id} · 有效期至{" "}
                        {new Date(inv.expires_at).toLocaleString()}
                      </div>
                    </div>
                    {isPending && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleAcceptInvitation(inv)}
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                        >
                          <Check className="h-3 w-3" />
                          {isBusy ? "处理中..." : "接受邀请"}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDeclineInvitation(inv)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                        >
                          <X className="h-3 w-3" />
                          拒绝
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Shared Projects Grid */}
      {!token ? (
        <p className="text-slate-500">
          登录后可查看已创建或加入的共享协同项目，并一键复制 shared_project_id 至桌面端使用。
        </p>
      ) : sharedProjects.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-4 text-center text-slate-500">
          暂无共享项目，可通过上方“创建共享项目”新建最多 100 个协同空间。
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {sharedProjects.map((sp) => {
            const isSelected = sp.shared_project_id === effectiveProjectId;
            const isCopied = copiedId === sp.shared_project_id;
            return (
              <div
                key={sp.shared_project_id}
                onClick={() => setSelectedSharedId(sp.shared_project_id)}
                className={`cursor-pointer rounded-xl border p-3.5 transition ${
                  isSelected
                    ? "border-emerald-500 bg-emerald-50/40"
                    : "border-slate-200 bg-slate-50/70 hover:border-slate-300"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="font-semibold text-slate-900">{sp.name}</div>
                  <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm">
                    {sp.my_role} · 席位 {sp.member_count ?? 1}/{sp.seat_limit ?? 5}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1 text-[10px] text-emerald-700">
                  <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-medium">P2P 优先直连 · 初始化/不通走充值流量</span>
                  {(sp.enabled_permissions ?? ["dev", "preview"]).map((perm) => (
                    <span key={perm} className="rounded bg-indigo-50 px-1.5 py-0.5 font-medium text-indigo-700">
                      {perm}
                    </span>
                  ))}
                </div>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-[11px] text-slate-600">
                    {sp.shared_project_id}
                  </span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void copyProjectId(sp.shared_project_id);
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                    >
                      {isCopied ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-600" /> 已复制
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> 复制 ID
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      disabled={memberControlsBusy}
                      aria-label={`管理「${sp.name}」的成员`}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleToggleManageMembers(sp);
                      }}
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                        managingProjectId === sp.shared_project_id
                          ? "border-emerald-300 bg-emerald-600 text-white"
                          : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                      }`}
                    >
                      <Users className="h-3 w-3" /> 成员管理
                    </button>
                  </div>
                </div>
                <div className="mt-1.5 text-[10px] text-slate-500">
                  创建于 {new Date(sp.created_at).toLocaleString()}
                  {sp.member_count !== undefined && ` · ${sp.member_count}/${sp.seat_limit ?? 5} 成员`}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Member List & Removal Panel */}
      {token && managedProject && (
        <div className="space-y-3 rounded-xl border border-emerald-200 bg-emerald-50/30 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                <Users className="h-4 w-4 text-emerald-600" />
                <span>
                  成员管理 · {managedProject.name} (
                  <span className="font-mono">{managedProject.shared_project_id}</span>)
                </span>
                <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm">
                  我的角色：{memberRole ?? managedProject.my_role}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500">
                共享项目角色与组织角色、已购席位分开。所有者可移除成员或向符合条件的协作者转移所有权。
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              {memberRole === "collaborator" && (
                <button
                  type="button"
                  disabled={memberControlsBusy || confirmation !== null}
                  onClick={() => setConfirmAction({ kind: "leave", projectId: managedProject.shared_project_id })}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-slate-700 disabled:opacity-50"
                >
                  退出共享项目
                </button>
              )}
              <button
                type="button"
                disabled={loadingMembers || memberControlsBusy}
                onClick={() => void loadProjectMembers(managedProject.shared_project_id)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3 w-3 ${loadingMembers ? "animate-spin" : ""}`}
                />
                刷新成员
              </button>
              <button
                type="button"
                disabled={memberControlsBusy}
                onClick={closeMemberList}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
                aria-label="关闭成员管理面板"
              >
                <X className="h-3 w-3" /> 关闭
              </button>
            </div>
          </div>

          {confirmation && (
            <div role="group" aria-label="确认成员操作" className="space-y-2 rounded-lg border border-amber-200 bg-amber-50 p-3">
              <p>
                {confirmation.kind === "leave"
                  ? `退出「${managedProject.name}」后，您将失去项目协作访问权。`
                  : confirmation.kind === "transfer"
                    ? `将「${managedProject.name}」的所有权转给 ${confirmation.member.email || confirmation.member.user_id} 后，您将成为协作者。对方须有有效付费席位。`
                    : `从「${managedProject.name}」移除 ${confirmation.member.email || confirmation.member.user_id} 后，对方将失去项目协作访问权。`}
                留在项目中的成员下次同步时需要更新密钥。
              </p>
              <div className="flex gap-2">
                <button type="button" disabled={savingMemberAction} onClick={() => setConfirmAction(null)} className="rounded-md border bg-white px-2.5 py-1">
                  取消
                </button>
                <button type="button" disabled={savingMemberAction} onClick={() => void handleConfirmMemberAction()} className="rounded-md bg-rose-700 px-2.5 py-1 font-medium text-white disabled:opacity-50">
                  {savingMemberAction ? "提交中..." : confirmation.kind === "leave" ? "确认退出" : confirmation.kind === "transfer" ? "确认转移" : "确认移除"}
                </button>
              </div>
            </div>
          )}

          {(() => {
            if (loadingMembers && members.length === 0) {
              return (
                <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-slate-500">
                  正在加载共享项目成员列表...
                </div>
              );
            }
            if (!currentList) {
              return <p className="text-slate-500">未取得成员列表，可点击「刷新成员」重试。</p>;
            }
            if (members.length === 0) {
              return (
                <div className="rounded-lg border border-dashed border-slate-200 bg-white p-4 text-center text-slate-500">
                  暂无已加入成员记录。
                </div>
              );
            }
            return (
              <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-[11px] text-slate-500">
                      <th className="px-3 py-2 font-medium">成员邮箱 / Email</th>
                      <th className="px-3 py-2 font-medium">用户 ID</th>
                      <th className="px-3 py-2 font-medium">角色</th>
                      <th className="px-3 py-2 font-medium">成员功能权限 (官网分配)</th>
                      <th className="px-3 py-2 font-medium">P2P Node ID</th>
                      <th className="px-3 py-2 text-right font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {members.map((member) => {
                      const canRemove =
                        isOwner &&
                        member.role !== "owner" &&
                        member.user_id !== me?.user_id;
                      return (
                        <tr key={member.user_id} className="hover:bg-slate-50">
                          <td className="px-3 py-2 font-medium text-slate-900">
                            {member.email || "-"}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                            {member.user_id}
                          </td>
                          <td className="px-3 py-2">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                member.role === "owner"
                                  ? "bg-amber-100 text-amber-800"
                                  : "bg-slate-100 text-slate-700"
                              }`}
                            >
                              {member.role}
                            </span>
                          </td>
                          <td className="px-3 py-2">
                            <div className="flex flex-wrap gap-1">
                              {PROJECT_PERMISSION_META.map((pm) => {
                                const activePerms =
                                  member.permissions && member.permissions.length > 0
                                    ? member.permissions
                                    : ["dev", "preview"];
                                const hasPerm = activePerms.includes(pm.id);
                                const unlocked =
                                  !managedProject.enabled_permissions ||
                                  managedProject.enabled_permissions.includes(pm.id);
                                return (
                                  <button
                                    key={pm.id}
                                    type="button"
                                    disabled={
                                      !isOwner ||
                                      member.role === "owner" ||
                                      savingPermUserId === member.user_id ||
                                      memberControlsBusy ||
                                      !unlocked
                                    }
                                    onClick={() =>
                                      void handleToggleMemberPerm(
                                        managedProject.shared_project_id,
                                        member,
                                        pm.id
                                      )
                                    }
                                    title={unlocked ? pm.desc : "该项目未购买此权限模块"}
                                    className={`rounded border px-1.5 py-0.5 text-[10px] font-medium transition ${
                                      hasPerm
                                        ? "border-indigo-300 bg-indigo-50 text-indigo-700"
                                        : "border-slate-200 bg-white text-slate-400"
                                    } disabled:opacity-60`}
                                  >
                                    {hasPerm ? "✓ " : "+ "}
                                    {pm.id}
                                  </button>
                                );
                              })}
                            </div>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                            <div>{member.node_id || "未上报节点"}</div>
                            {member.last_seen_at && (
                              <div className="text-[10px] text-slate-400">
                                最近活跃：
                                {new Date(member.last_seen_at).toLocaleString()}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {canRemove ? (
                              <div className="flex flex-wrap justify-end gap-1.5">
                                {member.role === "collaborator" && (
                                  <button
                                    type="button"
                                    disabled={memberControlsBusy || confirmation !== null}
                                    onClick={() => setConfirmAction({ kind: "transfer", projectId: managedProject.shared_project_id, member })}
                                    className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                                  >
                                    转移所有权
                                  </button>
                                )}
                                <button
                                  type="button"
                                  disabled={memberControlsBusy || confirmation !== null}
                                  onClick={() => setConfirmAction({ kind: "remove", projectId: managedProject.shared_project_id, member })}
                                  className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                                >
                                  <UserMinus className="h-3 w-3" />
                                  移除成员
                                </button>
                              </div>
                            ) : (
                              <span className="text-[11px] text-slate-400">
                                {member.role === "owner"
                                  ? "项目所有者"
                                  : "仅所有者可管理"}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            );
          })()}

          {/* Owner view of sent invitations for this project */}
          {(() => {
            const sentInvites = currentList?.invitations ?? [];
            if (!isOwner || sentInvites.length === 0) {
              return null;
            }
            return (
              <div className="space-y-2 border-t border-emerald-200/80 pt-3">
                <div className="text-[11px] font-semibold text-slate-700">
                  已发出的协作邀请（仅项目所有者可见）
                </div>
                <div className="space-y-1.5">
                  {sentInvites.map((inv) => (
                    <div
                      key={inv.invitation_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-slate-900">
                          {inv.invitee_email}
                        </span>
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600">
                          {inv.status}
                        </span>
                        <span className="text-[10px] text-slate-400">
                          截止 {new Date(inv.expires_at).toLocaleString()}
                        </span>
                      </div>
                      {inv.status === "pending" && (
                        <button
                          type="button"
                          disabled={memberControlsBusy || confirmation !== null}
                          onClick={() =>
                            void handleRevokeSentInvitation(
                              managedProject.shared_project_id,
                              inv
                            )
                          }
                          className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 text-[10px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                        >
                          {revokingInvitationId === inv.invitation_id
                            ? "撤回中..."
                            : "撤回邀请"}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            );
          })()}
        </div>
      )}
    </section>
  );
}
