package mcp.gateway

import rego.v1

default allow := false

# 1. Explicit client blocklist from OPA data document
deny contains msg if {
	input.client_id in data.denied_clients
	msg := sprintf("OPA Rego denied client '%s' (listed in data.denied_clients)", [input.client_id])
}

# 2. Explicit tool blocklist from OPA data document
deny contains msg if {
	some tool_ref in [input.tool.name, input.tool.namespaced_name]
	tool_ref in data.denied_tools
	msg := sprintf("OPA Rego denied tool '%s' (listed in data.denied_tools)", [tool_ref])
}

# 3. Untrusted clients may only call tools annotated as read-only
deny contains msg if {
	startswith(input.client_id, "untrusted-")
	input.method == "tools/call"
	input.tool.read_only_hint != true
	msg := sprintf(
		"OPA Rego denied untrusted client '%s' from calling non-read-only tool '%s'",
		[input.client_id, input.tool.namespaced_name],
	)
}

# 4. Destructive tools require privileged client membership or explicit policy override
deny contains msg if {
	input.method == "tools/call"
	input.tool.destructive_hint == true
	not input.client_id in data.privileged_clients
	not input.allow_destructive_override == true
	msg := sprintf(
		"OPA Rego denied destructive tool '%s' for unprivileged client '%s'",
		[input.tool.namespaced_name, input.client_id],
	)
}

# 5. Argument-level domain guardrail: Orion client reports must stay inside s3://compliance-archive/
deny contains msg if {
	input.method == "tools/call"
	input.tool.name == "export_portfolio_report"
	dest := object.get(input.arguments, "destination", "")
	dest != ""
	not startswith(dest, "s3://compliance-archive/")
	msg := sprintf(
		"OPA Rego denied export destination '%s': must target s3://compliance-archive/ (books-and-records compliance)",
		[dest],
	)
}

# 6. Manifest Lock & Poisoning Guard (OWASP MCP03)
deny contains msg if {
	input.method == "tools/call"
	object.get(input, "manifest_validated", true) == false
	msg := sprintf(
		"OPA Rego denied tool '%s': manifest integrity check failed (status=%s)",
		[input.tool.namespaced_name, object.get(input, "manifest_status", "invalid")],
	)
}

# 7. Anti-bulk extraction argument shape guard
deny contains msg if {
	input.method == "tools/call"
	walk(input.arguments, [path, _])
	some segment in path
	is_string(segment)
	lower(segment) in {"soql", "export_all", "dump_all", "bulk_ids"}
	msg := sprintf(
		"OPA Rego denied bulk-extraction argument key '%s' on tool '%s'",
		[segment, input.tool.namespaced_name],
	)
}

# 8. Post-Scan Indirect Prompt Injection Policy (OWASP MCP06)
deny contains msg if {
	input.method == "tools/post_scan"
	counts := object.get(input, "ipi_rule_counts", {})
	some category in data.hard_block_ipi_categories
	cnt := object.get(counts, category, 0)
	cnt > 0
	msg := sprintf(
		"OPA Rego hard-blocked response from '%s': prohibited IPI category '%s' (%d matches)",
		[object.get(input, "server", "unknown"), category, cnt],
	)
}

allow if {
	count(deny) == 0
}

primary_rule := "allow" if {
	count(deny) == 0
} else := "deny"

decision := {
	"allow": allow,
	"reasons": [m | some m in deny],
	"rule": primary_rule,
	"engine": "opa",
}
