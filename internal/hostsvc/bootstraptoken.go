package hostsvc

import (
	"context"
	"fmt"
)

// bootstrapTokenType is the type of the Secrets that kubeadm keeps its join tokens in.
const bootstrapTokenType = "bootstrap.kubernetes.io/token"

// dropBootstrapTokensScript deletes each bootstrap token Secret of kube-system. It reads Secret names only and prints no token.
const dropBootstrapTokensScript = `set -e; set -o pipefail; ` + kubectlNode + ` -n kube-system get secrets --field-selector type=` + bootstrapTokenType +
	` -o name | xargs -r ` + kubectlNode + ` -n kube-system delete --ignore-not-found`

// dropBootstrapTokens removes the join tokens that kind leaves in a new cluster. A single-node cluster never joins a node,
// and the token would let a peer on the kind network ask for a node client certificate.
func (s *Service) dropBootstrapTokens(ctx context.Context, node string) error {
	if _, err := s.nodeSh(ctx, node, dropBootstrapTokensScript); err != nil {
		return fmt.Errorf("delete the bootstrap tokens of %s: %w", node, err)
	}
	return nil
}
