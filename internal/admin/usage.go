package admin

import (
	"net/http"
	"strconv"

	"pi-codex/internal/usage"
)

func (h *Handler) usageJournal() *usage.Journal {
	if h.Gateway != nil {
		return h.Gateway.Journal
	}
	return nil
}

// usage serves the request journal and a filtered, paged list of recent requests.
func (h *Handler) usage(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	writeJSON(w, http.StatusOK, h.usageJournal().Query(usage.Query{
		Range:   query.Get("range"),
		Account: query.Get("account"),
		Model:   query.Get("model"),
		Status:  query.Get("status"),
		Limit:   limit,
		Offset:  offset,
	}))
}
