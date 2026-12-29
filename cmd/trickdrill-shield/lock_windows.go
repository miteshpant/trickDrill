package main

import "errors"

func (a *app) lockCommand(string, string) error {
	return errors.New("locking is not there for Windows yet")
}
