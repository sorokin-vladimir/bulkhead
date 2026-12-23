package native

// maxAlternatives bounds what one pattern unfolds into. The project config
// comes with the repository, and a few braces in a row are enough to fill the
// memory.
const maxAlternatives = 1000

// unfold lists the patterns that braces stand for: a{b,c} is ab and ac. Both
// hosts read braces as part of the name, so a rule with them covers no file.
// A pattern that stands for too many comes back as it is; the hook holds it.
func unfold(pat string) []string {
	var out []string
	todo := []string{pat}
	for len(todo) > 0 {
		next := todo[0]
		todo = todo[1:]
		if alts := alternatives(next); alts != nil {
			todo = append(alts, todo...)
		} else {
			out = append(out, next)
		}
		if len(out)+len(todo) > maxAlternatives {
			return []string{pat}
		}
	}
	return out
}

// alternatives replaces the first braces of pat by each of their parts. It is
// nil when there are none, or when they are escaped, stand in a character
// class or have no end.
func alternatives(pat string) []string {
	var parts []string
	open, start, depth := -1, 0, 0
	class := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[' && depth == 0:
			class = true
		case c == '{':
			if depth == 0 {
				open, start = i, i+1
			}
			depth++
		case c == ',' && depth == 1:
			parts = append(parts, pat[start:i])
			start = i + 1
		case c == '}' && depth > 0:
			depth--
			if depth > 0 {
				continue
			}
			parts = append(parts, pat[start:i])
			for j, part := range parts {
				parts[j] = pat[:open] + part + pat[i+1:]
			}
			return parts
		}
	}
	return nil
}
