package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
)

// The accounts are measured on every write (measureState), from the
// encoding just made by json.Marshal. Splitting it with json.Unmarshal
// validated and walked each byte once per level; these walk it once, by
// offsets, and trust it as well formed (a malformed value is an error, not
// a guess).

var errRawJSON = errors.New("vault: malformed state encoding")

// rawSpace skips JSON whitespace from i.
func rawSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// rawString returns the index just past the string that starts at b[i]
// (a quote).
func rawString(b []byte, i int) (int, error) {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i + 1, nil
		}
	}
	return 0, errRawJSON
}

// rawSkip returns the index just past the value that starts at b[i].
func rawSkip(b []byte, i int) (int, error) {
	i = rawSpace(b, i)
	if i >= len(b) {
		return 0, errRawJSON
	}
	switch b[i] {
	case '"':
		return rawString(b, i)
	case '{', '[':
		depth := 0
		for ; i < len(b); i++ {
			switch b[i] {
			case '"':
				j, err := rawString(b, i)
				if err != nil {
					return 0, err
				}
				i = j - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, nil
				}
			}
		}
		return 0, errRawJSON
	default: // a number, true, false or null
		j := i
		for j < len(b) && b[j] != ',' && b[j] != '}' && b[j] != ']' && b[j] != ' ' && b[j] != '\t' && b[j] != '\n' && b[j] != '\r' {
			j++
		}
		if j == i {
			return 0, errRawJSON
		}
		return j, nil
	}
}

// rawKV is one member of an object: its key as encoded (with its quotes)
// and its value.
type rawKV struct {
	key, val []byte
}

// rawObject splits the object b into its members, in order.
func rawObject(b []byte) ([]rawKV, error) {
	i := rawSpace(b, 0)
	if i >= len(b) || b[i] != '{' {
		return nil, errRawJSON
	}
	var out []rawKV
	i = rawSpace(b, i+1)
	if i < len(b) && b[i] == '}' {
		return out, rawEnd(b, i+1)
	}
	for {
		i = rawSpace(b, i)
		if i >= len(b) || b[i] != '"' {
			return nil, errRawJSON
		}
		k, err := rawString(b, i)
		if err != nil {
			return nil, err
		}
		key := b[i:k]
		i = rawSpace(b, k)
		if i >= len(b) || b[i] != ':' {
			return nil, errRawJSON
		}
		vs := rawSpace(b, i+1)
		ve, err := rawSkip(b, vs)
		if err != nil {
			return nil, err
		}
		out = append(out, rawKV{key, b[vs:ve]})
		i = rawSpace(b, ve)
		if i >= len(b) {
			return nil, errRawJSON
		}
		if b[i] == '}' {
			return out, rawEnd(b, i+1)
		}
		if b[i] != ',' {
			return nil, errRawJSON
		}
		i++
	}
}

// rawArray splits the array b into its elements; null, or no value (a
// member absent), is no elements.
func rawArray(b []byte) ([][]byte, error) {
	i := rawSpace(b, 0)
	if t := bytes.TrimSpace(b); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	if i >= len(b) || b[i] != '[' {
		return nil, errRawJSON
	}
	var out [][]byte
	i = rawSpace(b, i+1)
	if i < len(b) && b[i] == ']' {
		return out, rawEnd(b, i+1)
	}
	for {
		vs := rawSpace(b, i)
		ve, err := rawSkip(b, vs)
		if err != nil {
			return nil, err
		}
		out = append(out, b[vs:ve])
		i = rawSpace(b, ve)
		if i >= len(b) {
			return nil, errRawJSON
		}
		if b[i] == ']' {
			return out, rawEnd(b, i+1)
		}
		if b[i] != ',' {
			return nil, errRawJSON
		}
		i++
	}
}

// rawEnd checks nothing but whitespace follows a value.
func rawEnd(b []byte, i int) error {
	if rawSpace(b, i) != len(b) {
		return errRawJSON
	}
	return nil
}

// rawKey decodes an encoded key (with its quotes).
func rawKey(k []byte) string {
	if bytes.IndexByte(k, '\\') < 0 {
		return string(k[1 : len(k)-1])
	}
	var s string
	if json.Unmarshal(k, &s) != nil {
		return ""
	}
	return s
}

// rawFields returns the values of the named members of object b (nil for
// a member absent), as json.Unmarshal into a struct would find them: the
// last of a repeated key, an exact match first, else one equal under case
// folding. A malformed object is an error, with no values.
func rawFields(b []byte, names ...string) ([][]byte, error) {
	out := make([][]byte, len(names))
	kvs, err := rawObject(b)
	if err != nil {
		return out, err
	}
	exact := make([]bool, len(names))
	for _, kv := range kvs {
		key := rawKey(kv.key)
		for j, n := range names {
			if key == n {
				out[j], exact[j] = kv.val, true
			} else if !exact[j] && bytes.EqualFold([]byte(key), []byte(n)) {
				out[j] = kv.val
			}
		}
	}
	return out, nil
}

// rawStr decodes a string value; "" for anything else.
func rawStr(v []byte) string {
	if len(v) < 2 || v[0] != '"' {
		return ""
	}
	return rawKey(v)
}

// rawInt decodes an integer value; 0 for anything else.
func rawInt(v []byte) int {
	n, err := strconv.Atoi(string(v))
	if err != nil {
		return 0
	}
	return n
}
