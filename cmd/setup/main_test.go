package main

import "testing"

func TestTranslations(t *testing.T) {
	got, err := translations()
	if err != nil {
		t.Fatal(err)
	}
	if v := got["register"].(map[string]any)["title"]; v != "アカウントを作る" {
		t.Fatalf("got %v", v)
	}
}
