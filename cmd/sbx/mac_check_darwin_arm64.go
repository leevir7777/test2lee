package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func init() {
	runMacCheck = func(args []string) error {
		if len(args) != 0 {
			return errors.New("用法为 sandbox mac-check，无需其他参数")
		}
		_, err := fmt.Fprint(os.Stdout, sbx.MacCheckReport())
		return err
	}
}
