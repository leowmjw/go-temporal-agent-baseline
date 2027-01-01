// Phase 2 (Enforce): default-deny. Only least-privilege profile-scoped permit
// rules pass; everything else is enforce_deny unless an approved timed baseline
// expansion window is active for the workload's profile.

@id("permit-openai-chat")
permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when {
    principal.profile == "level2-coding-workers" &&
    context.tls == true &&
    context.host == "api.openai.com" &&
    (context.path == "/v1/chat/completions" || context.path == "/v1/responses") &&
    context has model &&
    context.model != ""
};

@id("permit-anthropic-messages")
permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when {
    principal.profile == "level2-coding-workers" &&
    context.tls == true &&
    context.host == "api.anthropic.com" &&
    context.path == "/v1/messages" &&
    context has model &&
    context.model != ""
};

@id("permit-go-module-proxy")
permit(
    principal is Sandbox,
    action in [Action::"GET", Action::"HEAD"],
    resource is Endpoint
) when {
    principal.profile == "profile-go-api" &&
    context.tls == true &&
    (context.host == "proxy.golang.org" || context.host == "sum.golang.org")
};

@id("permit-npm-registry")
permit(
    principal is Sandbox,
    action in [Action::"GET", Action::"HEAD"],
    resource is Endpoint
) when {
    principal.profile == "profile-bun-ts" &&
    context.tls == true &&
    context.host == "registry.npmjs.org"
};

@id("permit-pypi")
permit(
    principal is Sandbox,
    action in [Action::"GET", Action::"HEAD"],
    resource is Endpoint
) when {
    principal.profile == "profile-python-uv" &&
    context.tls == true &&
    (context.host == "pypi.org" || context.host == "files.pythonhosted.org")
};

// --- Hard guardrails: always block (even during discovery or baseline expansion) ---

@id("forbid-imds")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "169.254.169.254" ||
    context.host == "169.254.169.254." ||
    context.host == "fd00:ec2::254" ||
    context.host == "100.100.100.200" ||
    context.host == "0.0.0.0"
};

@id("forbid-cloud-metadata")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "metadata.google.internal" ||
    context.host == "metadata.goog" ||
    context.host == "metadata.azure.internal"
};

@id("forbid-loopback-temporal")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "localhost" ||
    context.host == "localhost." ||
    context.host == "127.0.0.1" ||
    context.host == "::1" ||
    context.host == "[::1]"
};

@id("forbid-delete")
forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
);
