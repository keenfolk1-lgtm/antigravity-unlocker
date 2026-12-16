package config

import (
	"errors"
	"net"
	"strings"
)

// AIAndIDEDomains is the curated, de-bloated AI & IDE domain set for Smart PAC v4.
var AIAndIDEDomains = []string{
	// Google Antigravity
	"antigravity.google",
	"antigravity-unleash.goog",
	"antigravity-unlocker.pages.dev",
	"antigravity.dev",
	"daily-cloudcode-pa.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"cloudaicompanion.googleapis.com",
	"daily-cloud-pa.clients6.google.com",
	"aicode.googleapis.com",

	// Google AI Studio, Gemini & Auth
	"accounts.youtube.com",
	"challenges.cloudflare.com",
	"auth.openai.com",
	"auth0.openai.com",
	"clerk.com",
	"workos.com",
	"aistudio.google.com",
	"ai.studio",
	"aistudio.google",
	"makersuite.google.com",
	"alkalimakersuite-pa.clients6.google.com",
	"alkalimakersuiteapplets.pa.clients6.google.com",
	"webchannel-alkalimakersuite-pa.clients6.google.com",
	"generativelanguage.googleapis.com",
	"gemini.google.com",
	"gemini.google",
	"geminiweb-pa.clients6.google.com",
	"notebooklm.google.com",
	"notebooklm.google",
	"colab.research.google.com",
	"colab.google",
	"labs.google",
	"deepmind.google",
	"ai.google",
	"ai.google.dev",
	"jules.google",
	"firebase.studio",
	"accounts.google.com",
	"oauth2.googleapis.com",
	"googleapis.com",
	"gstatic.com",
	"googleusercontent.com",
	"usercontent.goog",
	"run.app",
	"web.app",
	"firebaseapp.com",
	"appspot.com",
	"withgoogle.com",
	"google.dev",
	"apis.google.com",
	"policies.google.com",
	"google.com",

	// Anthropic / Claude
	"anthropic.com",
	"claude.ai",
	"claude.com",

	// OpenAI / ChatGPT / Codex
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"auth0.com",

	// Cursor / Windsurf / Codeium
	"cursor.sh",
	"cursor.com",
	"api2.cursor.sh",
	"windsurf.com",
	"codeium.com",

	// MCP & Developer Package Registries
	"github.com",
	"api.github.com",
	"raw.githubusercontent.com",
	"githubusercontent.com",
	"ghcr.io",
	"npmjs.org",
	"registry.npmjs.org",
	"pypi.org",
	"files.pythonhosted.org",
	"astral.sh",
	"pkg.go.dev",
	"crates.io",
	"modelcontextprotocol.io",
	"smithery.ai",
	"context7.com",
	"glama.ai",
}

// RUDirectDomains stay on DIRECT even if overlapping rules exist.
var RUDirectDomains = []string{
	"gosuslugi.ru",
	"sberbank.ru",
	"online.sberbank.ru",
	"tbank.ru",
	"tinkoff.ru",
	"vtb.ru",
	"alfabank.ru",
	"yandex.ru",
	"ya.ru",
	"vk.com",
	"ozon.ru",
	"wildberries.ru",
	"avito.ru",
	"kinopoisk.ru",
	"rzd.ru",
	"nalog.gov.ru",
	"mos.ru",
}

// BuiltinSelfBypassDomains must never be routed back into the local proxy.
var BuiltinSelfBypassDomains = []string{
	"localhost",
	"localhost.localdomain",
	"pixelstore.space",
}

// NormalizeDomain cleans a user-supplied domain/URL and validates hostname safety.
func NormalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return "", errors.New("введите доменное имя")
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.Count(s, ":") == 1 {
		if idx := strings.IndexByte(s, ':'); idx > 0 {
			s = s[:idx]
		}
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", errors.New("пустой домен после очистки")
	}
	if s == "localhost" || strings.HasSuffix(s, ".local") || strings.HasSuffix(s, ".localhost") {
		return "", errors.New("локальные домены не добавляются в туннель")
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return "", errors.New("укажите доменное имя, а не IP-адрес")
	}
	if !strings.Contains(s, ".") {
		return "", errors.New("домен должен содержать зону (например, example.com)")
	}
	if len(s) > 253 {
		return "", errors.New("слишком длинный домен")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("некорректный формат домена")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("некорректный формат домена")
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			valid := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
			if !valid {
				return "", errors.New("недопустимые символы в домене")
			}
		}
	}
	return s, nil
}
