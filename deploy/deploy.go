// Package deploy holds the files a server needs besides the program, so that
// the program can write them itself.
package deploy

import _ "embed"

//go:embed config.example.json
var Config string

// App is a manifest for "central-auth app apply".
//
//go:embed app.example.json
var App string

//go:embed central-auth.service
var Service string

//go:embed certbot-reload-nginx.sh
var RenewalHook string

// The apply units put apps from the dashboard into NGINX.
//
//go:embed central-auth-apply.service
var ApplyService string

//go:embed central-auth-apply.path
var ApplyPath string
