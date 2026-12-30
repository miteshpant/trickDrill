package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The company's directory (Okta, Microsoft Entra ID and others) can add and
// shut out people by itself, with the SCIM 2.0 protocol (RFC 7643 and 7644).
// It covers users only: who may do what comes from the sign-in service.

const (
	scimUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimWork  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimError = "urn:ietf:params:scim:api:messages:2.0:Error"
)

func scimAnswer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func scimFail(w http.ResponseWriter, status int, kind, detail string) {
	m := map[string]any{"schemas": []string{scimError}, "status": strconv.Itoa(status), "detail": detail}
	if kind != "" {
		m["scimType"] = kind
	}
	scimAnswer(w, status, m)
}

func (s *Server) scimPerson(p Person) map[string]any {
	m := map[string]any{"schemas": []string{scimUser, scimWork}, "id": p.ID, "userName": p.UserName, "active": !p.Blocked,
		"emails": []any{map[string]any{"value": p.Name, "primary": true, "type": "work"}},
		"meta":   map[string]any{"resourceType": "User", "location": s.URL + "/scim/v2/Users/" + p.ID}}
	if p.External != "" {
		m["externalId"] = p.External
	}
	if p.Team != "" {
		m[scimWork] = map[string]any{"department": p.Team}
	}
	return m
}

var userFilter = regexp.MustCompile(`(?i)^\s*(userName|externalId|emails\.value|emails\[type eq "work"\]\.value)\s+eq\s+"([^"\\]*)"\s*$`)

func (s *Server) scim(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.Store.mu.Lock()
	ok := s.m.Directory != "" && hash(token) == s.m.Directory
	s.Store.mu.Unlock()
	if !ok {
		scimFail(w, http.StatusUnauthorized, "", "not a valid token")
		return
	}
	what, id, _ := strings.Cut(strings.Trim(strings.TrimPrefix(r.URL.Path, "/scim/v2"), "/"), "/")
	switch {
	case what == "ServiceProviderConfig" && r.Method == "GET":
		no := map[string]any{"supported": false}
		scimAnswer(w, 200, map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"}, "patch": map[string]any{"supported": true},
			"bulk": map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0}, "filter": map[string]any{"supported": true, "maxResults": 200},
			"changePassword": no, "sort": no, "etag": no,
			"authenticationSchemes": []any{map[string]any{"type": "oauthbearertoken", "name": "Token", "description": "A token made on the People page", "primary": true}}})
	case what == "ResourceTypes" && id == "" && r.Method == "GET":
		scimAnswer(w, 200, map[string]any{"schemas": []string{scimList}, "totalResults": 1, "startIndex": 1, "itemsPerPage": 1, "Resources": []any{
			map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUser,
				"schemaExtensions": []any{map[string]any{"schema": scimWork, "required": false}}}}})
	case (what == "Groups" || what == "Schemas") && id == "" && r.Method == "GET":
		scimAnswer(w, 200, map[string]any{"schemas": []string{scimList}, "totalResults": 0, "startIndex": 1, "itemsPerPage": 0, "Resources": []any{}})
	case what == "Users" && id == "" && r.Method == "GET":
		s.scimFind(w, r)
	case what == "Users" && (id == "") == (r.Method == "POST") && (r.Method == "GET" || r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE"):
		s.scimChange(w, r, id)
	default:
		scimFail(w, http.StatusNotFound, "", "there is nothing here")
	}
}

func (s *Server) scimFind(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var field, want string
	if f := q.Get("filter"); f != "" {
		m := userFilter.FindStringSubmatch(f)
		if m == nil {
			scimFail(w, http.StatusBadRequest, "invalidFilter", "only userName, externalId or emails.value eq \"...\"")
			return
		}
		field, want = strings.ToLower(m[1]), same(m[2])
	}
	var found []Person
	s.Store.mu.Lock()
	for _, p := range s.m.People {
		if p.ID == "" {
			continue
		}
		switch {
		case field == "" || field == "username" && same(p.UserName) == want || field == "externalid" && same(p.External) == want || strings.HasPrefix(field, "emails") && same(p.Name) == want:
			found = append(found, *p)
		}
	}
	s.Store.mu.Unlock()
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	start, count := 1, 200
	if n, err := strconv.Atoi(q.Get("startIndex")); err == nil {
		start = max(n, 1)
	}
	if n, err := strconv.Atoi(q.Get("count")); err == nil {
		count = min(max(n, 0), 200)
	}
	res := []any{}
	for i := start - 1; i < len(found) && len(res) < count; i++ {
		res = append(res, s.scimPerson(found[i]))
	}
	scimAnswer(w, 200, map[string]any{"schemas": []string{scimList}, "totalResults": len(found), "startIndex": start, "itemsPerPage": len(res), "Resources": res})
}

type scimIn struct {
	UserName string `json:"userName"`
	External string `json:"externalId"`
	Active   any    `json:"active"`
	Emails   []struct {
		Value   string `json:"value"`
		Primary any    `json:"primary"`
	} `json:"emails"`
	Work struct {
		Department string `json:"department"`
	} `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"`
}

func (in scimIn) put(p *Person) error {
	p.UserName, p.External, p.Team = in.UserName, in.External, in.Work.Department
	mail := ""
	for _, e := range in.Emails {
		if yes, _ := truth(e.Primary); mail == "" || yes {
			mail = e.Value
		}
	}
	if mail == "" {
		mail = in.UserName
	}
	p.Name = mail
	if in.Active != nil {
		on, ok := truth(in.Active)
		if !ok {
			return errors.New("active is true or false")
		}
		p.Blocked = !on
	}
	return nil
}

// truth reads a yes or no; Entra sends "False" as text.
func truth(v any) (yes, ok bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		b, err := strconv.ParseBool(strings.ToLower(x))
		return b, err == nil
	}
	return false, false
}

// patch applies one operation. What we do not keep is let through: directories
// send names and titles too.
func patch(p *Person, op, path string, v any) error {
	op = strings.ToLower(op)
	if op != "add" && op != "replace" && op != "remove" {
		return errors.New("op is add, replace or remove")
	}
	if path == "" {
		m, ok := v.(map[string]any)
		if !ok || op == "remove" {
			return errors.New("value must be an object when there is no path")
		}
		for k, x := range m {
			if sub, ok := x.(map[string]any); ok && strings.EqualFold(k, scimWork) {
				for k2, y := range sub {
					if err := patch(p, op, scimWork+":"+k2, y); err != nil {
						return err
					}
				}
				continue
			}
			if err := patch(p, op, k, x); err != nil {
				return err
			}
		}
		return nil
	}
	str, isText := v.(string)
	low := strings.ToLower(path)
	switch {
	case low == "active":
		on, ok := truth(v)
		if !ok {
			return errors.New("active is true or false")
		}
		p.Blocked = !on
	case low == "username" || low == "externalid" || low == strings.ToLower(scimWork+":department") || strings.HasPrefix(low, "emails[") && strings.HasSuffix(low, "].value"):
		if op == "remove" {
			str, isText = "", true
		}
		if !isText {
			return errors.New(path + " must be text")
		}
		switch {
		case low == "username":
			if same(p.Name) == same(p.UserName) {
				p.Name = str
			}
			p.UserName = str
		case low == "externalid":
			p.External = str
		case strings.HasPrefix(low, "emails["):
			p.Name = str
		default:
			p.Team = str
		}
	}
	return nil
}

func (s *Server) scimChange(w http.ResponseWriter, r *http.Request, id string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		scimFail(w, http.StatusBadRequest, "invalidSyntax", "cannot be read")
		return
	}
	s.Store.mu.Lock()
	var old Person
	for _, p := range s.m.People {
		if id != "" && p.ID == id {
			old = *p
		}
	}
	p, status, what := old, 200, "changed "
	kind := "invalidValue"
	err = nil
	switch {
	case id != "" && old.ID == "":
		s.Store.mu.Unlock()
		scimFail(w, http.StatusNotFound, "", "no such user")
		return
	case r.Method == "GET":
		s.Store.mu.Unlock()
		scimAnswer(w, 200, s.scimPerson(p))
		return
	case r.Method == "DELETE": // still shut out here: their sign-in may work a while longer
		p.Blocked, p.ID, p.UserName, p.External = true, "", "", ""
		status, what = http.StatusNoContent, "removed "
	case r.Method == "PATCH":
		var in struct {
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			}
		}
		if err = json.Unmarshal(body, &in); err != nil {
			kind = "invalidSyntax"
		}
		for _, o := range in.Operations {
			if err == nil {
				err = patch(&p, o.Op, o.Path, o.Value)
			}
		}
	default:
		var in scimIn
		if err = json.Unmarshal(body, &in); err != nil {
			kind = "invalidSyntax"
			break
		}
		if r.Method == "POST" {
			p, status, what = Person{ID: secret(10)}, http.StatusCreated, "added "
		}
		err = in.put(&p)
	}
	if err == nil && status != http.StatusNoContent && (p.UserName == "" || p.Name == "" || !text(p.UserName, 120) || !text(p.Name, 120) || !text(p.External, 200) || !text(p.Team, 60)) {
		err = errors.New("userName, the email address, externalId or department is missing or too long")
	}
	if err != nil {
		s.Store.mu.Unlock()
		scimFail(w, http.StatusBadRequest, kind, err.Error())
		return
	}
	for k, x := range s.m.People {
		if x.ID != "" && x.ID != p.ID && status != http.StatusNoContent && (same(x.UserName) == same(p.UserName) || k == same(p.Name)) {
			s.Store.mu.Unlock()
			scimFail(w, http.StatusConflict, "uniqueness", "there is such a user already")
			return
		}
	}
	was := s.person(p.Name)
	if old.ID == "" && p.Team == "" { // known here before the directory was
		p.Team = was.Team
	}
	// Whom a person shut out here, a person lets in again.
	if p.Barred = old.Barred || was.Barred; p.Barred {
		p.Blocked = true
	}
	if p.Blocked {
		what += "and shut out "
	}
	if err = s.did("directory", what+p.Name); err == nil {
		if old.Name != "" && same(old.Name) != same(p.Name) {
			delete(s.m.People, same(old.Name))
		}
		err = s.setPerson(p)
	}
	s.Store.mu.Unlock()
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "could not store")
		return
	}
	if p.Blocked {
		s.endSessions(p.Name)
	}
	if old.Name != "" && same(old.Name) != same(p.Name) {
		s.endSessions(old.Name)
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", s.URL+"/scim/v2/Users/"+p.ID)
	}
	scimAnswer(w, status, s.scimPerson(p))
}
