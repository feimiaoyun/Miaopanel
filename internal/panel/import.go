package panel

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ImportLineError is one rule the importer skipped.
type ImportLineError struct {
	Line  int    `json:"line"`
	Error string `json:"error"`
}

// ImportResult is how many rules were created and which lines were skipped.
type ImportResult struct {
	Created int               `json:"created"`
	Errors  []ImportLineError `json:"errors"`
}

type importItem struct {
	line int
	in   ForwardIn
	err  error
}

// ParseImportText accepts one JSON object, a JSON array, or one object per line.
// Nyanpass lines use dest, listen_port and tls.sni. Our own rule fields work too.
func ParseImportText(text, groupID string) []importItem {
	text = strings.TrimSpace(text)
	if text == "" {
		return []importItem{{line: 1, err: fmt.Errorf("没有规则")}}
	}
	if strings.HasPrefix(text, "[") {
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(text), &arr); err != nil {
			return []importItem{{line: 1, err: fmt.Errorf("这不是 JSON 数组")}}
		}
		out := make([]importItem, 0, len(arr))
		for _, one := range arr {
			out = append(out, decodeImportRule(one, 1, groupID))
		}
		if len(out) == 0 {
			return []importItem{{line: 1, err: fmt.Errorf("没有规则")}}
		}
		return out
	}
	var out []importItem
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, ",") {
			line = strings.TrimSpace(strings.TrimSuffix(line, ","))
		}
		var raw json.RawMessage
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			out = append(out, importItem{line: i + 1, err: fmt.Errorf("这行不是 JSON")})
			continue
		}
		out = append(out, decodeImportRule(raw, i+1, groupID))
	}
	if len(out) == 0 {
		return []importItem{{line: 1, err: fmt.Errorf("没有规则")}}
	}
	return out
}

func decodeImportRule(raw json.RawMessage, line int, groupID string) importItem {
	var body struct {
		Dest       json.RawMessage `json:"dest"`
		ListenPort int             `json:"listen_port"`
		Port       int             `json:"port"`
		Name       string          `json:"name"`
		Target     string          `json:"target"`
		SNI        string          `json:"sni"`
		Proto      string          `json:"proto"`
		Bind       string          `json:"bind"`
		GroupID    string          `json:"group_id"`
		TLS        *struct {
			SNI string `json:"sni"`
		} `json:"tls"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return importItem{line: line, err: fmt.Errorf("这行不是规则")}
	}
	target := strings.TrimSpace(body.Target)
	if len(body.Dest) > 0 {
		got, err := firstDest(body.Dest)
		if err != nil {
			return importItem{line: line, err: err}
		}
		if got != "" {
			target = got
		}
	}
	if target == "" {
		return importItem{line: line, err: fmt.Errorf("缺少出口，写成 host:port")}
	}
	port := body.ListenPort
	if port == 0 {
		port = body.Port
	}
	sni := strings.TrimSpace(body.SNI)
	if body.TLS != nil && strings.TrimSpace(body.TLS.SNI) != "" {
		sni = strings.TrimSpace(body.TLS.SNI)
	}
	gid := strings.TrimSpace(body.GroupID)
	if gid == "" {
		gid = groupID
	}
	proto := body.Proto
	if sni != "" {
		proto = "tcp"
	}
	return importItem{line: line, in: ForwardIn{
		Name: body.Name, GroupID: gid, Port: port, Target: target, SNI: sni, Proto: proto, Bind: body.Bind,
	}}
}

func firstDest(raw json.RawMessage) (string, error) {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return strings.TrimSpace(one), nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		if len(many) == 0 {
			return "", fmt.Errorf("缺少出口，写成 host:port")
		}
		return strings.TrimSpace(many[0]), nil
	}
	return "", fmt.Errorf("出口要写成 host:port")
}

// ImportForwards creates every recognizable rule in the chosen entry group.
// A bad line is skipped. Nodes are updated after the rules that did apply.
func (s *Store) ImportForwards(groupID, text string) (ImportResult, []SnapPush, error) {
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return ImportResult{}, nil, fmt.Errorf("先选一个入口组")
	}
	items := ParseImportText(text, groupID)
	var res ImportResult
	if res.Errors == nil {
		res.Errors = []ImportLineError{}
	}
	var last []SnapPush
	for _, it := range items {
		if it.err != nil {
			res.Errors = append(res.Errors, ImportLineError{Line: it.line, Error: it.err.Error()})
			continue
		}
		if it.in.GroupID == "" {
			it.in.GroupID = groupID
		}
		_, one, err := s.CreateForward(it.in)
		if err != nil {
			res.Errors = append(res.Errors, ImportLineError{Line: it.line, Error: err.Error()})
			continue
		}
		res.Created++
		if len(one) > 0 {
			last = one
		}
	}
	if res.Created == 0 && len(res.Errors) > 0 {
		return res, nil, fmt.Errorf("%s", res.Errors[0].Error)
	}
	return res, last, nil
}
