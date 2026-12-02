// Package refsvc is the in-memory reference service the kit's own tests call.
package refsvc

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

// Server implements ReportService over a fixed set of reports and counts calls per procedure.
type Server struct {
	mu      sync.Mutex
	reports map[string]*refv1.Report
	calls   map[string]int
	panicOn string
}

var _ refv1connect.ReportServiceHandler = (*Server)(nil)

// NewServer returns a server holding reports r1, r2 and r3.
func NewServer() *Server {
	s := &Server{reports: map[string]*refv1.Report{}, calls: map[string]int{}}
	for _, id := range []string{"r1", "r2", "r3"} {
		s.reports[id] = &refv1.Report{Id: id, Title: "Report " + id}
	}
	return s
}

// Calls returns how many times the method behind procedure ran.
func (s *Server) Calls(procedure string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[procedure]
}

// PanicOn makes the method behind procedure panic.
func (s *Server) PanicOn(procedure string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.panicOn = procedure
}

func (s *Server) enter(procedure string) func() {
	s.mu.Lock()
	s.calls[procedure]++
	if s.panicOn == procedure {
		s.mu.Unlock()
		panic("refsvc: panic requested")
	}
	return s.mu.Unlock
}

func (s *Server) ListReports(ctx context.Context, req *connect.Request[refv1.ListReportsRequest]) (*connect.Response[refv1.ListReportsResponse], error) {
	defer s.enter(refv1connect.ReportServiceListReportsProcedure)()
	all, ids := rpc.VisibleFromContext(ctx)
	res := &refv1.ListReportsResponse{}
	for _, id := range slices.Sorted(maps.Keys(s.reports)) {
		r := s.reports[id]
		if (all || slices.Contains(ids, id)) && strings.Contains(r.GetTitle(), req.Msg.GetTitleContains()) {
			res.Reports = append(res.Reports, proto.CloneOf(r))
		}
		if len(res.Reports) == int(req.Msg.GetLimit()) {
			break
		}
	}
	return connect.NewResponse(res), nil
}

func (s *Server) UpdateReport(_ context.Context, req *connect.Request[refv1.UpdateReportRequest]) (*connect.Response[refv1.UpdateReportResponse], error) {
	defer s.enter(refv1connect.ReportServiceUpdateReportProcedure)()
	r, ok := s.reports[req.Msg.GetReportId()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, nil)
	}
	r.Title = req.Msg.GetTitle()
	return connect.NewResponse(&refv1.UpdateReportResponse{Report: proto.CloneOf(r)}), nil
}

func (s *Server) GetStatus(context.Context, *connect.Request[refv1.GetStatusRequest]) (*connect.Response[refv1.GetStatusResponse], error) {
	defer s.enter(refv1connect.ReportServiceGetStatusProcedure)()
	return connect.NewResponse(&refv1.GetStatusResponse{Ok: true}), nil
}

func (s *Server) PurgeReports(context.Context, *connect.Request[refv1.PurgeReportsRequest]) (*connect.Response[refv1.PurgeReportsResponse], error) {
	defer s.enter(refv1connect.ReportServicePurgeReportsProcedure)()
	return connect.NewResponse(&refv1.PurgeReportsResponse{}), nil
}

// GetCaller returns the username of the principal the chain admitted.
func (s *Server) GetCaller(ctx context.Context, _ *connect.Request[refv1.GetCallerRequest]) (*connect.Response[refv1.GetCallerResponse], error) {
	defer s.enter(refv1connect.ReportServiceGetCallerProcedure)()
	return connect.NewResponse(&refv1.GetCallerResponse{Username: principal.FromContext(ctx).Username}), nil
}
