const $ = (id) => document.getElementById(id);
let organizations = [];
let selectedOrganization = null;
let lastSecret = "";

function cookie(name) {
  const item = document.cookie.split("; ").find((part) => part.startsWith(name + "="));
  return item ? decodeURIComponent(item.split("=").slice(1).join("=")) : "";
}
async function api(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) headers.set("X-CSRF-Token", cookie("st_csrf"));
  const response = await fetch(path, { ...options, method, headers, credentials: "same-origin" });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(body.detail?.message || body.detail || "Request failed (" + response.status + ")");
    error.status = response.status;
    throw error;
  }
  return body;
}
function status(message, error = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", error);
}
function showSecret(value) {
  lastSecret = value;
  $("secret-value").textContent = value;
  $("one-time-secret").classList.remove("hidden");
}
function row(container, title, detail, actionLabel, action, extraLabel, extraAction) {
  const item = document.createElement("div");
  item.className = "list-row";
  const info = document.createElement("div");
  const strong = document.createElement("strong");
  strong.textContent = title;
  const small = document.createElement("small");
  small.textContent = detail || "";
  info.append(strong, small);
  item.append(info);
  if (actionLabel) {
    const button = document.createElement("button");
    button.className = "button quiet";
    button.textContent = actionLabel;
    button.addEventListener("click", action);
    item.append(button);
  }
  if (extraLabel) {
    const extra = document.createElement("button");
    extra.className = "button quiet";
    extra.textContent = extraLabel;
    extra.addEventListener("click", extraAction);
    item.append(extra);
  }
  container.append(item);
}
function currentPath(path) {
  if (!selectedOrganization) throw new Error("Choose an organization first.");
  return "/v1/organizations/" + encodeURIComponent(selectedOrganization.organization_id) + path;
}
async function loadOrganizations() {
  const me = await api("/v1/me");
  organizations = me.organizations || [];
  $("organization-list").replaceChildren();
  organizations.forEach((org) => {
    const button = document.createElement("button");
    button.className = "org-choice" + (selectedOrganization?.organization_id === org.organization_id ? " active" : "");
    button.textContent = org.name + " · " + org.role;
    button.addEventListener("click", () => selectOrganization(org));
    $("organization-list").append(button);
  });
  if (!selectedOrganization && organizations.length) await selectOrganization(organizations[0]);
  if (!organizations.length) {
    selectedOrganization = null;
    $("organization-name").textContent = "Create your first organization";
    $("organization-meta").textContent = "You will become its owner.";
  }
}
async function selectOrganization(org) {
  selectedOrganization = org;
  $("organization-name").textContent = org.name;
  $("organization-meta").textContent = org.slug + " · " + org.role;
  $("provision-button").disabled = !["owner", "admin"].includes(org.role);
  $("gateway-rotate-button").disabled = org.role !== "owner";
  $("billing-portal-button").disabled = org.role !== "owner";
  $("billing-form").querySelector("button[type=submit]").disabled = org.role !== "owner";
  $("support-grant-form").querySelector("button[type=submit]").disabled = org.role !== "owner";
  await loadOrganizations();
  await refreshOrganization();
}
async function refreshOrganization() {
  if (!selectedOrganization) return;
  const gateway = await api(currentPath("/gateway"));
  $("gateway-status").textContent = gateway.status === "provisioned" ? "Trust Gateway connected · Tenant " + gateway.tenant_id : "Gateway not provisioned yet.";
  const [agents, permissions, members, invitations, events, billing, usage, supportGrants] = await Promise.all([
    gateway.status === "provisioned" ? api(currentPath("/agents")) : Promise.resolve({agents: []}),
    gateway.status === "provisioned" ? api(currentPath("/permissions")) : Promise.resolve({permissions: []}),
    api(currentPath("/members")),
    ["owner", "admin"].includes(selectedOrganization.role) ? api(currentPath("/invitations")) : Promise.resolve({invitations: []}),
    ["owner", "admin"].includes(selectedOrganization.role) ? api(currentPath("/security-events")) : Promise.resolve({events: []}),
    api(currentPath("/billing")),
    api(currentPath("/usage")),
    ["owner", "admin"].includes(selectedOrganization.role) ? api(currentPath("/support-grants")) : Promise.resolve({support_grants: []})
  ]);
  $("billing-status").textContent = billing.effective_plan + " plan · " + billing.status +
    (billing.current_period_end ? " · renews/ends " + new Date(billing.current_period_end).toLocaleDateString() : "");
  $("billing-portal-button").disabled = selectedOrganization.role !== "owner" || !billing.has_billing_customer;
  $("usage-list").replaceChildren();
  Object.entries(usage.usage || {}).forEach(([metric, item]) => row($("usage-list"), metric.replaceAll("_", " "), item.used + " / " + item.limit + " · " + item.remaining + " remaining"));
  $("agent-list").replaceChildren();
  (agents.agents || []).forEach((agent) => row($("agent-list"), agent.display_name, agent.agent_id + " · " + agent.status,
    agent.status === "active" && ["owner", "admin"].includes(selectedOrganization.role) ? "Revoke" : "",
    async () => { await api(currentPath("/agents/" + encodeURIComponent(agent.agent_id) + "/revoke"), {method:"POST"}); status("Agent revoked."); await refreshOrganization(); },
    agent.status === "active" && ["owner", "admin"].includes(selectedOrganization.role) ? "Rotate key" : "",
    async () => { const result = await api(currentPath("/agents/" + encodeURIComponent(agent.agent_id) + "/rotate"), {method:"POST"}); if (result.agent_credential) showSecret(result.agent_credential); status("Agent credential rotated."); await refreshOrganization(); }));
  $("permission-list").replaceChildren();
  (permissions.permissions || []).forEach((permission) => row($("permission-list"), permission.action, permission.agent_id + " → " + permission.resource + " · " + permission.status,
    permission.status === "active" && ["owner", "admin"].includes(selectedOrganization.role) ? "Revoke" : "",
    async () => { await api(currentPath("/permissions/" + encodeURIComponent(permission.permission_id)), {method:"DELETE"}); status("Permission revoked."); await refreshOrganization(); }));
  $("member-list").replaceChildren();
  (members.members || []).forEach((member) => row($("member-list"), member.email || member.subject, member.role + " · " + member.status));
  $("invitation-list").replaceChildren();
  (invitations.invitations || []).forEach((invite) => row($("invitation-list"), invite.email, invite.role + " · " + invite.status,
    invite.status === "pending" ? "Revoke" : "",
    async () => { await api(currentPath("/invitations/" + encodeURIComponent(invite.invitation_id)), {method:"DELETE"}); status("Invitation revoked."); await refreshOrganization(); }));
  $("support-grant-list").replaceChildren();
  (supportGrants.support_grants || []).forEach((grant) => row($("support-grant-list"), grant.email,
    grant.scopes.join(", ") + " · " + grant.status + " · expires " + new Date(grant.expires_at).toLocaleString(),
    ["pending", "active"].includes(grant.status) && selectedOrganization.role === "owner" ? "Revoke" : "",
    async () => { await api(currentPath("/support-grants/" + encodeURIComponent(grant.grant_id)), {method:"DELETE"}); status("Support access revoked."); await refreshOrganization(); }));
  $("event-list").replaceChildren();
  (events.events || []).forEach((event) => row($("event-list"), event.event_type, new Date(event.created_at).toLocaleString() + " · " + event.outcome));
}
async function loadSupportConsole(data = null) {
  data = data || await api("/v1/support/grants");
  if (!data.support_grants || !data.support_grants.length) return false;
  $("workspace-grid").classList.add("hidden");
  $("support-console").classList.remove("hidden");
  $("support-workspace-button").classList.add("hidden");
  $("support-access-list").replaceChildren();
  data.support_grants.forEach((grant) => {
    const item = document.createElement("div");
    item.className = "support-grant";
    const heading = document.createElement("strong");
    heading.textContent = grant.organization_name;
    const detail = document.createElement("p");
    detail.textContent = grant.scopes.join(", ") + " · expires " + new Date(grant.expires_at).toLocaleString();
    item.append(heading, detail);
    const actions = document.createElement("div");
    actions.className = "inline-form";
    const addAction = (label, scope, path) => {
      if (!grant.scopes.includes(scope)) return;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "button quiet";
      button.textContent = label;
      button.addEventListener("click", async () => {
        try {
          const result = await api("/v1/organizations/" + encodeURIComponent(grant.organization_id) + "/support/" + path);
          $("support-result").textContent = JSON.stringify(result, null, 2);
        } catch (error) { status(error.message, true); }
      });
      actions.append(button);
    };
    addAction("Health", "read_health", "summary");
    addAction("Agents", "read_agent_metadata", "agents");
    addAction("Security events", "read_security_events", "security-events");
    item.append(actions);
    $("support-access-list").append(item);
  });
  return true;
}
async function showOrganizationWorkspace() {
  $("support-console").classList.add("hidden");
  $("workspace-grid").classList.remove("hidden");
  $("support-workspace-button").classList.add("hidden");
  try {
    const grants = await api("/v1/support/grants");
    if (grants.support_grants && grants.support_grants.length) {
      $("support-workspace-button").classList.remove("hidden");
    }
  } catch (error) { status(error.message, true); }
}
async function boot() {
  const linkParams = new URLSearchParams(location.hash.slice(1));
  const invitationFromLink = linkParams.get("invite");
  const supportFromLink = linkParams.get("support");
  if (invitationFromLink) sessionStorage.setItem("st_pending_invitation", invitationFromLink);
  if (supportFromLink) sessionStorage.setItem("st_pending_support", supportFromLink);
  if (invitationFromLink || supportFromLink) history.replaceState(null, "", location.pathname);
  try {
    const session = await api("/auth/session");
    const license = await api("/v1/license/status");
    if (!license.required) {
      $("license-status").textContent = "SaaS deployment · license managed by the service operator.";
    } else {
      $("license-status").textContent = "Self-hosted license · " + license.status +
        " · valid through " + new Date(license.expires_at * 1000).toLocaleDateString();
    }
    const pendingInvitation = sessionStorage.getItem("st_pending_invitation");
    if (pendingInvitation) {
      try {
        await api("/v1/invitations/accept", {method:"POST", body:JSON.stringify({token:pendingInvitation})});
        status("Your organization invitation was accepted.");
      } catch (error) { status(error.message, true); }
      finally { sessionStorage.removeItem("st_pending_invitation"); }
    }
    const pendingSupport = sessionStorage.getItem("st_pending_support");
    if (pendingSupport) {
      try {
        await api("/v1/support-grants/accept", {method:"POST", body:JSON.stringify({token:pendingSupport})});
        status("Customer-approved support access accepted.");
      } catch (error) { status(error.message, true); }
      finally { sessionStorage.removeItem("st_pending_support"); }
    }
    $("signed-out").classList.add("hidden");
    $("console").classList.remove("hidden");
    $("login-link").classList.add("hidden");
    $("logout-button").classList.remove("hidden");
    $("identity-label").textContent = session.identity.display_name || session.identity.email || "Signed in";
    await loadOrganizations();
    const supportGrants = await api("/v1/support/grants");
    if (supportGrants.support_grants && supportGrants.support_grants.length) {
      if (organizations.length) $("support-workspace-button").classList.remove("hidden");
      else await loadSupportConsole(supportGrants);
    }
  } catch (error) {
    $("signed-out").classList.remove("hidden");
    $("console").classList.add("hidden");
    $("login-link").classList.remove("hidden");
    $("identity-label").textContent = "Not signed in";
    if (error.status !== 401) status(error.message, true);
  }
}
$("organization-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  try {
    const result = await api("/v1/organizations", {method:"POST", body:JSON.stringify(data)});
    status("Organization created.");
    await loadOrganizations();
    const created = organizations.find((org) => org.organization_id === result.organization_id);
    if (created) await selectOrganization(created);
    event.currentTarget.reset();
  } catch (error) { status(error.message, true); }
});
$("provision-button").addEventListener("click", async () => {
  try { await api(currentPath("/provision"), {method:"POST"}); status("Trust Gateway provisioned."); await refreshOrganization(); }
  catch (error) { status(error.message, true); }
});
$("gateway-rotate-button").addEventListener("click", async () => {
  try { await api(currentPath("/gateway/rotate-credentials"), {method:"POST"}); status("Gateway tenant credentials rotated."); await refreshOrganization(); }
  catch (error) { status(error.message, true); }
});
$("agent-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  try {
    const result = await api(currentPath("/agents"), {method:"POST", body:JSON.stringify(data)});
    if (result.agent_credential) showSecret(result.agent_credential);
    status("Agent registered. Copy its credential now.");
    event.currentTarget.reset();
    await refreshOrganization();
  } catch (error) { status(error.message, true); }
});
$("permission-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form));
  data.allow_high_risk = form.elements.allow_high_risk.checked;
  try { await api(currentPath("/permissions"), {method:"POST", body:JSON.stringify(data)}); status("Permission saved."); form.reset(); await refreshOrganization(); }
  catch (error) { status(error.message, true); }
});
$("billing-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const plan = new FormData(event.currentTarget).get("plan");
  try {
    const result = await api(currentPath("/billing/checkout"), {
      method:"POST",
      body:JSON.stringify({plan, request_id:crypto.randomUUID()})
    });
    location.assign(result.checkout_url);
  } catch (error) { status(error.message, true); }
});
$("billing-portal-button").addEventListener("click", async () => {
  try {
    const result = await api(currentPath("/billing/portal"), {method:"POST"});
    location.assign(result.portal_url);
  } catch (error) { status(error.message, true); }
});
$("support-grant-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const scopes = form.getAll("scopes");
  if (!scopes.length) { status("Select at least one read-only support scope.", true); return; }
  try {
    const result = await api(currentPath("/support-grants"), {
      method:"POST",
      body:JSON.stringify({
        email:form.get("email"),
        scopes,
        expires_in_minutes:Number(form.get("expires_in_minutes"))
      })
    });
    if (result.support_token) showSecret(result.support_token);
    status(result.delivery === "email" ? "Support invitation email sent." : "Development support token created.");
    event.currentTarget.reset();
    await refreshOrganization();
  } catch (error) { status(error.message, true); }
});
$("invite-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  try {
    const result = await api(currentPath("/invitations"), {method:"POST", body:JSON.stringify(data)});
    if (result.invitation_token) {
      showSecret(result.invitation_token);
      status("Development invitation created. Store and deliver the one-time token securely.");
    } else {
      status("Invitation email sent. The link expires in seven days.");
    }
    event.currentTarget.reset();
    await refreshOrganization();
  } catch (error) { status(error.message, true); }
});
$("refresh-button").addEventListener("click", async () => {
  try { await loadOrganizations(); await refreshOrganization(); status("Workspace refreshed."); }
  catch (error) { status(error.message, true); }
});
$("support-workspace-button").addEventListener("click", async () => { await loadSupportConsole(); });
$("support-back-button").addEventListener("click", showOrganizationWorkspace);
$("logout-button").addEventListener("click", async () => {
  try { await api("/auth/logout", {method:"POST"}); location.assign("/"); }
  catch (error) { status(error.message, true); }
});
$("close-secret").addEventListener("click", () => { lastSecret = ""; $("secret-value").textContent = ""; $("one-time-secret").classList.add("hidden"); });
$("copy-secret").addEventListener("click", async () => {
  if (!lastSecret) return;
  try { await navigator.clipboard.writeText(lastSecret); status("Credential copied. Store it securely."); }
  catch { status("Clipboard access unavailable; select and copy the displayed value.", true); }
});
boot();
