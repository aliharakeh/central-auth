package config

// Lock does nothing on Windows, which is only for development.
func Lock(string) (func() error, error) { return func() error { return nil }, nil }
