package main

import "golang.org/x/sys/windows"

func flushPairInput(fd int) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(fd))
}
