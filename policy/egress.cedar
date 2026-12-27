// Phase 2 (Enforce): default-deny. Only these promoted permit rules pass;
// everything else is enforce_deny unless an approved timed baseline
// expansion window is active for the workload's profile.

@id("permit-llm-gateway")
permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when {
    principal.profile == "level2-coding-workers" &&
    context.host == "api.openai.com"
};

@id("permit-go-module-proxy")
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    principal.profile == "profile-go-api" &&
    context.host == "proxy.golang.org"
};

@id("permit-npm-registry")
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    principal.profile == "profile-bun-ts" &&
    context.host == "registry.npmjs.org"
};

@id("permit-pypi")
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    principal.profile == "profile-python-uv" &&
    context.host == "pypi.org"
};

// --- Hard guardrails -----------------------------------------------------

@id("forbid-imds")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "169.254.169.254"
};

@id("forbid-delete")
forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
);
