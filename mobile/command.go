// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/confund0/siproxygo-lib"
)

type commandResultJSON struct {
	Status    string              `json:"status"`
	SessionID string              `json:"sessionId"`
	Fields    map[string][]string `json:"fields,omitempty"`
	Notes     []commandNoteJSON   `json:"notes,omitempty"`
}

type commandNoteJSON struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func commandResultToJSON(r bisat.CommandResult) commandResultJSON {
	out := commandResultJSON{Status: r.Status, SessionID: r.SessionID}
	if len(r.Fields) > 0 {
		out.Fields = make(map[string][]string, len(r.Fields))
		for _, f := range r.Fields {
			out.Fields[f.Var] = f.Values
		}
	}
	for _, n := range r.Notes {
		out.Notes = append(out.Notes, commandNoteJSON{Type: n.Type, Text: n.Text})
	}
	return out
}

func parseCommandFieldsJSON(s string) ([]bisat.FormField, error) {
	if s == "" || s == "null" {
		return nil, nil
	}
	var m map[string][]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, fmt.Errorf("bad fieldsJSON: %w", err)
	}
	vars := make([]string, 0, len(m))
	for v := range m {
		if v != "FORM_TYPE" {
			vars = append(vars, v)
		}
	}
	sort.Strings(vars)
	if _, ok := m["FORM_TYPE"]; ok {
		vars = append([]string{"FORM_TYPE"}, vars...)
	}
	fields := make([]bisat.FormField, 0, len(vars))
	for _, v := range vars {
		fields = append(fields, bisat.FormField{Var: v, Values: m[v]})
	}
	return fields, nil
}

func (c *Client) ExecuteCommand(to, node, fieldsJSON string) (reqID string) {
	defer c.recoverPanic("ExecuteCommand")
	fields, err := parseCommandFieldsJSON(fieldsJSON)
	if err != nil {
		return c.doFailed("ExecuteCommand", inputError(err.Error()))
	}
	return c.do("ExecuteCommand", func(ctx context.Context, core *bisat.Client) (any, error) {
		res, err := core.ExecuteCommand(ctx, to, node, fields)
		if err != nil {
			return nil, err
		}
		return commandResultToJSON(res), nil
	})
}
