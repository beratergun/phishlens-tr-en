# Threat model
Untrusted inputs are message text and URLs. The analyzer never opens URLs, resolves DNS,
executes code, downloads attachments, or persists user content. Inputs are bounded.
The score is advisory and should be presented with findings, not as a certainty.
