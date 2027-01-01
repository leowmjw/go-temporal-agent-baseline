// Phase 1 (Scoped Discovery): allow outbound HTTPS only to explicitly approved
// discovery endpoints (LLM providers, official package registries, GitHub HTTPS)
// while hard forbid guardrails always block metadata, loopback, and DELETE calls.

@id("baseline-discovery-llm")
permit(
    principal is Sandbox,
    action in [
        Action::"GET",
        Action::"HEAD",
        Action::"POST",
        Action::"OPTIONS"
    ],
    resource is Endpoint
) when {
    context.tls == true &&
    (context.host == "api.openai.com" || context.host == "api.anthropic.com")
};

@id("baseline-discovery-registries")
permit(
    principal is Sandbox,
    action in [
        Action::"GET",
        Action::"HEAD",
        Action::"OPTIONS"
    ],
    resource is Endpoint
) when {
    context.tls == true &&
    (
        context.host == "proxy.golang.org" ||
        context.host == "sum.golang.org" ||
        context.host == "registry.npmjs.org" ||
        context.host == "pypi.org" ||
        context.host == "files.pythonhosted.org"
    )
};

@id("baseline-discovery-github")
permit(
    principal is Sandbox,
    action in [
        Action::"GET",
        Action::"HEAD",
        Action::"POST",
        Action::"OPTIONS"
    ],
    resource is Endpoint
) when {
    context.tls == true &&
    (context.host == "github.com" || context.host == "objects.githubusercontent.com")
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
