package apply

import "errors"

func lock(string) (func() error, error) { return nil, errors.New("only works on Linux") }
