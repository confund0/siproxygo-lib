// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package form

type Field func(*Data)

func Title(s string) Field {
	return func(data *Data) {
		data.title = s
	}
}

func Instructions(s string) Field {
	return func(data *Data) {
		data.instructions = s
	}
}

var (
	Result Field = result
)

var (
	result Field = func(data *Data) {
		data.typ = TypeResult
	}
)

type Option func(*field)

var (
	Required Option = required
)

var (
	required Option = func(f *field) {
		f.required = true
	}
)

func Desc(s string) Option {
	return func(f *field) {
		f.desc = s
	}
}

func Value(s string) Option {
	return func(f *field) {
		f.value = append(f.value, s)
	}
}

func Label(s string) Option {
	return func(f *field) {
		f.label = s
	}
}

func ListItem(label, value string) Option {
	return func(f *field) {
		f.option = append(f.option, FieldOpt{
			Label: label,
			Value: value,
		})
	}
}

func getFieldOpts(f *field, o ...Option) {
	for _, opt := range o {
		opt(f)
	}
}
