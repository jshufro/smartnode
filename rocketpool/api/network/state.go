package network

import (
	"fmt"

	"github.com/rocket-pool/smartnode/rocketpool/api/response"
	"github.com/rocket-pool/smartnode/rocketpool/api/snroute"
	"github.com/rocket-pool/smartnode/shared/services/state"
	"github.com/rocket-pool/smartnode/shared/types/api"
)

// NodeStateCache is the cached per-node NetworkState maintained by the node daemon.
type NodeStateCache interface {
	GetState() *state.NetworkStateIndex
}

var nodeStateCache NodeStateCache

// SetNodeStateCache registers the node daemon's StateLocker for /api/network/statefornode.
func SetNodeStateCache(cache NodeStateCache) {
	nodeStateCache = cache
}

func getNetworkStateForNode() (*api.NetworkStateResponse, error) {
	if nodeStateCache == nil {
		return nil, fmt.Errorf("node state cache is not available")
	}
	ns := nodeStateCache.GetState()
	if ns == nil {
		return nil, fmt.Errorf("node network state is not ready yet")
	}
	return &api.NetworkStateResponse{NetworkState: ns}, nil
}

func networkStateForNodeHandler(ctx snroute.Context) {
	resp, err := getNetworkStateForNode()
	response.WriteResponse(ctx.Writer, resp, err)
}
