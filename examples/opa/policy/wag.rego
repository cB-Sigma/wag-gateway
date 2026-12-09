# The gateway asks POST /v1/data/wag/allow with {"input": <request>}, where
# the request is an AuthZEN access evaluation: subject, action, resource,
# context. The gateway's own rules already allowed it; this can only say no.
package wag

default allow := false

# Agents: only agent_011demo may get tokens for the reports API, and only
# for reports:read.
allow if {
	input.action.name == "issue_credential"
	input.subject.type == "agent"
	input.subject.properties.agent_id == "agent_011demo"
	input.resource.id == "https://reports.example.test"
	count(input.context.scopes) > 0
	every s in input.context.scopes { s == "reports:read" }
}
