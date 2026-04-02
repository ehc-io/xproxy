package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ANSI color codes
const (
	reset   = "\033[0m"
	dim     = "\033[2m"
	bold    = "\033[1m"
	red     = "\033[31m"
	green   = "\033[32m"
	yellow  = "\033[33m"
	cyan    = "\033[36m"
	white   = "\033[37m"
	boldRed = "\033[1;31m"
)

type ColorHandler struct {
	w     io.Writer
	level slog.Level
	attrs []slog.Attr
	group string
	mu    *sync.Mutex
}

func New(w io.Writer, level string) *slog.Logger {
	return slog.New(&ColorHandler{
		w:     w,
		level: parseLevel(level),
		mu:    &sync.Mutex{},
	})
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func (h *ColorHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.level
}

func (h *ColorHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder

	// Timestamp
	ts := r.Time.Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(&b, "%s%s%s  ", dim, ts, reset)

	// Level
	lvl := r.Level.String()
	switch r.Level {
	case slog.LevelDebug:
		fmt.Fprintf(&b, "%s%-5s%s  ", cyan, lvl, reset)
	case slog.LevelInfo:
		fmt.Fprintf(&b, "%s%-5s%s  ", green, lvl, reset)
	case slog.LevelWarn:
		fmt.Fprintf(&b, "%s%-5s%s  ", yellow, lvl, reset)
	case slog.LevelError:
		fmt.Fprintf(&b, "%s%-5s%s  ", red, lvl, reset)
	}

	// Message
	fmt.Fprintf(&b, "%s%-8s%s", bold, r.Message, reset)

	// Attributes
	// Collect pre-set attrs and record attrs
	allAttrs := make([]slog.Attr, 0, len(h.attrs)+int(r.NumAttrs()))
	allAttrs = append(allAttrs, h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		allAttrs = append(allAttrs, a)
		return true
	})

	for _, a := range allAttrs {
		key := a.Key
		val := a.Value.String()

		switch key {
		case "method":
			fmt.Fprintf(&b, "  %s%s%s", bold+white, val, reset)
		case "url":
			fmt.Fprintf(&b, "  %s", val)
		case "status":
			code := val
			color := white
			if strings.HasPrefix(code, "2") {
				color = green
			} else if strings.HasPrefix(code, "3") {
				color = cyan
			} else if strings.HasPrefix(code, "4") {
				color = yellow
			} else if strings.HasPrefix(code, "5") {
				color = red
			}
			fmt.Fprintf(&b, "  %s%s%s", color, code, reset)
		case "latency":
			dur, err := time.ParseDuration(val)
			color := white
			if err == nil {
				if dur > time.Second {
					color = boldRed
				} else if dur > 500*time.Millisecond {
					color = yellow
				}
			}
			fmt.Fprintf(&b, "  %s%s%s", color, val, reset)
		case "bytes":
			fmt.Fprintf(&b, "  %s", val)
		default:
			fmt.Fprintf(&b, "  %s%s%s=%s", dim, key, reset, val)
		}
	}

	b.WriteString("\n")

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *ColorHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	newAttrs := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(newAttrs, h.attrs)
	copy(newAttrs[len(h.attrs):], attrs)
	return &ColorHandler{
		w:     h.w,
		level: h.level,
		attrs: newAttrs,
		group: h.group,
		mu:    h.mu,
	}
}

func (h *ColorHandler) WithGroup(name string) slog.Handler {
	return &ColorHandler{
		w:     h.w,
		level: h.level,
		attrs: h.attrs,
		group: name,
		mu:    h.mu,
	}
}
