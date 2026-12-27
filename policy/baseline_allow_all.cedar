// Phase 1 (Discovery): default-allow outbound calls for new workloads so
// onboarding is low-friction while the MITM proxy records every call into
// SQLite for later rule synthesis.

@id("baseline-allow-all")
permit(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.tls == true
};

// --- Hard guardrails: these forbid rules hold even during discovery -----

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
