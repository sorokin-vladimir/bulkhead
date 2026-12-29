// Package ojson reads and writes JSON objects keeping their key order, so a
// settings file someone else owns comes back the way it was, plus our keys.
package ojson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

type entry struct {
	key string
	val any
}

// Object is a JSON object that remembers key order.
type Object struct{ entries []entry }

// NewObject returns an empty object.
func NewObject() *Object { return &Object{} }

// Get returns the value under key.
func (o *Object) Get(key string) (any, bool) {
	for _, e := range o.entries {
		if e.key == key {
			return e.val, true
		}
	}
	return nil, false
}

// Set replaces the value under key in place, or appends key at the end.
func (o *Object) Set(key string, val any) {
	for i := range o.entries {
		if o.entries[i].key == key {
			o.entries[i].val = val
			return
		}
	}
	o.entries = append(o.entries, entry{key, val})
}

// Delete removes key and its value.
func (o *Object) Delete(key string) {
	o.entries = slices.DeleteFunc(o.entries, func(e entry) bool { return e.key == key })
}

// Empty reports whether o has no keys.
func (o *Object) Empty() bool { return len(o.entries) == 0 }

// Child returns the object under key, replacing a missing or non-object value.
func (o *Object) Child(key string) *Object {
	if v, ok := o.Get(key); ok {
		if child, ok := v.(*Object); ok {
			return child
		}
	}
	child := NewObject()
	o.Set(key, child)
	return child
}

// AddStrings appends to the array under key each string it does not hold yet,
// and reports how many it added.
func (o *Object) AddStrings(key string, items []string) int {
	var arr []any
	if v, ok := o.Get(key); ok {
		arr, _ = v.([]any)
	}
	have := map[string]bool{}
	for _, v := range arr {
		if s, ok := v.(string); ok {
			have[s] = true
		}
	}
	added := 0
	for _, s := range items {
		if !have[s] {
			arr = append(arr, s)
			have[s] = true
			added++
		}
	}
	o.Set(key, arr)
	return added
}

// RemoveStrings drops from the array under key every string in items and
// reports how many it dropped. A missing key stays missing.
func (o *Object) RemoveStrings(key string, items []string) int {
	v, ok := o.Get(key)
	if !ok {
		return 0
	}
	arr, ok := v.([]any)
	if !ok {
		return 0
	}
	drop := map[string]bool{}
	for _, s := range items {
		drop[s] = true
	}
	var kept []any
	for _, item := range arr {
		if s, ok := item.(string); ok && drop[s] {
			continue
		}
		kept = append(kept, item)
	}
	if kept == nil {
		kept = []any{}
	}
	o.Set(key, kept)
	return len(arr) - len(kept)
}

// Path returns the object reached through keys, without creating any.
func (o *Object) Path(keys ...string) (*Object, bool) {
	cur := o
	for _, k := range keys {
		v, ok := cur.Get(k)
		if !ok {
			return nil, false
		}
		if cur, ok = v.(*Object); !ok {
			return nil, false
		}
	}
	return cur, true
}

// Parse reads a JSON document whose top level is an object.
func Parse(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the top-level object")
	}
	if _, ok := v.(*Object); !ok {
		return nil, errors.New("the top level is not an object")
	}
	return v, nil
}

func parseValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := NewObject()
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("object key is %T", keyTok)
				}
				val, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				obj.entries = append(obj.entries, entry{key, val})
			}
			_, err := dec.Token()
			return obj, err
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			_, err := dec.Token()
			return arr, err
		}
		return nil, fmt.Errorf("unexpected %v", t)
	default:
		return t, nil
	}
}

// Encode writes v with two-space indentation and a trailing newline.
func Encode(v any) ([]byte, error) {
	var b strings.Builder
	if err := encode(&b, v, ""); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return []byte(b.String()), nil
}

func encode(b *strings.Builder, v any, indent string) error {
	inner := indent + "  "
	switch x := v.(type) {
	case *Object:
		if len(x.entries) == 0 {
			b.WriteString("{}")
			return nil
		}
		b.WriteString("{\n")
		for i, e := range x.entries {
			b.WriteString(inner)
			writeString(b, e.key)
			b.WriteString(": ")
			if err := encode(b, e.val, inner); err != nil {
				return err
			}
			if i < len(x.entries)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(indent + "}")
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteString("[\n")
		for i, item := range x {
			b.WriteString(inner)
			if err := encode(b, item, inner); err != nil {
				return err
			}
			if i < len(x)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(indent + "]")
	case string:
		writeString(b, x)
	case json.Number:
		b.WriteString(x.String())
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case nil:
		b.WriteString("null")
	default:
		return fmt.Errorf("cannot encode %T", v)
	}
	return nil
}

func writeString(b *strings.Builder, s string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	b.WriteString(strings.TrimSuffix(buf.String(), "\n"))
}
