// Package docscheck keeps the documentation in step with the code. Its
// tests (run by go test ./...) check that:
//
//   - docs/reference/configuration.md documents every configuration field
//     (found by walking the config structs' yaml tags), lists no field that
//     does not exist, and states the defaults and limits the code uses;
//   - every gateway configuration in a YAML code block under docs/, and
//     every gateway.yaml under examples/, passes the same parsing and
//     building that `wag-gateway check` runs. A block whose first line
//     starts with "# fragment" is an intentionally partial snippet and is
//     skipped.
package docscheck
