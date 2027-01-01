package main

import (
	"errors"
	"net/http"
	"strings"
)

func (s *server) handleFleet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleLocationCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
		Role string `json:"role"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return
	}
	if _, err := s.fleet.addLocation(body.Name, body.IP, body.Role); err != nil {
		writeFleetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleLocationDelete(w http.ResponseWriter, r *http.Request) {
	if !postID(w, r, s.fleet.deleteLocation) {
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleTunnelCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name       string `json:"name"`
		LocationID string `json:"location_id"`
		SpoofIP    string `json:"spoof_ip"`
		Key        string `json:"key"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return
	}
	if _, err := s.fleet.addTunnel(body.Name, body.LocationID, body.SpoofIP, body.Key); err != nil {
		writeFleetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleTunnelDelete(w http.ResponseWriter, r *http.Request) {
	if !postID(w, r, s.fleet.deleteTunnel) {
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleProxyCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name     string `json:"name"`
		TunnelID string `json:"tunnel_id"`
		Port     int    `json:"port"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return
	}
	if _, err := s.fleet.addProxy(body.Name, body.TunnelID, body.Port); err != nil {
		writeFleetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	if !postID(w, r, s.fleet.deleteProxy) {
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleProxyStart(w http.ResponseWriter, r *http.Request) {
	if !postID(w, r, s.fleet.startProxy) {
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleProxyStop(w http.ResponseWriter, r *http.Request) {
	if !postID(w, r, s.fleet.stopProxy) {
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleAccept(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled bool   `json:"enabled"`
		SpoofIP string `json:"spoof_ip"`
		Key     string `json:"key"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return
	}
	if err := s.fleet.setAccept(body.Enabled, body.SpoofIP, body.Key); err != nil {
		writeFleetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func (s *server) handleCore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Core string `json:"core"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return
	}
	if err := s.fleet.setCore(body.Core); err != nil {
		writeFleetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.fleet.snapshot())
}

func postID(w http.ResponseWriter, r *http.Request, fn func(string) error) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return false
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "درخواست نامعتبر است")
		return false
	}
	if err := fn(strings.TrimSpace(body.ID)); err != nil {
		writeFleetErr(w, err)
		return false
	}
	return true
}

func writeFleetErr(w http.ResponseWriter, err error) {
	var input inputError
	if errors.As(err, &input) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, "ذخیره ممکن نشد")
}
