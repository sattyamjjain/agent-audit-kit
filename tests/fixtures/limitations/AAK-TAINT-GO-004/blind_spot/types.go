package main

import (
	"net/http"
	"time"
)

type handlers struct {
	client *http.Client
}

func newHandlers() *handlers {
	return &handlers{client: &http.Client{Timeout: 10 * time.Second}}
}
