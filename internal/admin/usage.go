package admin

import (
	"net/http"
	"strconv"

	"pi-codex/internal/usage"
)

// usage serves the request journal: range summary, trend, breakdowns, and a
// filtered, paged list of recent requests.
func (h *Handler) usage(w http.ResponseWriter, r *http.Request) {
	var journal *usage.Journal
	if h.Gateway != nil {
		journal = h.Gateway.Journal
	}
	query := r.URL.Query()
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	writeJSON(w, http.StatusOK, journal.Query(usage.Query{
		Range:   query.Get("range"),
		Account: query.Get("account"),
		Model:   query.Get("model"),
		Status:  query.Get("status"),
		Limit:   limit,
		Offset:  offset,
	}))
}
