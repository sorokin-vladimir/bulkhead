package core

// Trace collects how output was filtered, for the verbose journal. It is
// written to disk, so nothing in it may come from the content of a file or of
// the output: no values, no key names, no error texts, no lengths or hashes.
type Trace struct {
	Replaced []Replaced
	Sources  []Source
}

// Replaced counts the replacements of one kind from one source.
type Replaced struct {
	Kind string `json:"kind"`
	// Source is a file, an environment variable or a token format.
	Source string `json:"source"`
	// Guess is true for values that only looked like a secret.
	Guess bool `json:"guess,omitempty"`
	Count int  `json:"count"`
}

// Source is one protected file as the filter read it.
type Source struct {
	File   string `json:"file"`
	Format string `json:"format,omitempty"`
	// Values is how many values of the file are looked for.
	Values int `json:"values"`
	// Guess is true when the format is not known or the file does not follow
	// it, so pieces that look like a secret were taken.
	Guess bool `json:"guess,omitempty"`
	// Skipped is a fixed code for why the file gave no values.
	Skipped string `json:"skipped,omitempty"`
}
