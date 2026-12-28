// Package deploy holds the files a server needs besides the program, so that
// the program can write them itself.
package deploy

import _ "embed"

//go:embed config.example.json
var Config string

//go:embed central-auth.service
var Service string

//go:embed certbot-reload-nginx.sh
var RenewalHook string
