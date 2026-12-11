# Network module comparison control

Clean control for the removed-default finding. The fixture registry publishes
two exact versions, 1.0.0 and 1.0.1, that each declare the same network subnet
input with the same default. The release IDs differ and the archive hashes
match. Both fixture releases were actively promoted before the comparison.

The reader's CLI comparison returns an empty changes array. The earlier removed
default does not appear here. This checks precision for the interface finding.
An empty static comparison does not certify compatibility, real infrastructure
behavior or a safe upgrade for every caller.
