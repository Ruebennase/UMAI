// Package umaijs embeds the zero-dependency browser relay scripts (umai.js and umai-spool.js)
// so Go servers can serve deterministic client assets without CWD-relative filesystem lookups.
package umaijs

import _ "embed"

//go:embed umai.js
var UmaiJS []byte

//go:embed umai-spool.js
var UmaiSpoolJS []byte
