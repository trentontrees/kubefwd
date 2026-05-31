package daemon

import (
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/txn2/kubefwd/pkg/fwddaemon"
)

// SocketPath is the Unix socket path the privileged helper listens on.
var SocketPath string

// Cmd runs the kubefwd privileged daemon (loopback aliases and /etc/hosts writes).
var Cmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run the privileged kubefwd helper (root/sudo)",
	Long: `Listen on a Unix domain socket and perform privileged operations for a user-run kubefwd client.

Start once per machine/session:
  sudo kubefwd daemon

Then run the client without sudo:
  kubefwd --use-daemon -n default

The client connects with your UID and uses your KUBECONFIG; only network and hosts changes run as root.`,
	Example: `  sudo kubefwd daemon
  sudo kubefwd daemon --socket /var/run/kubefwd.sock`,
	Run: func(_ *cobra.Command, _ []string) {
		if err := fwddaemon.RunServer(SocketPath); err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	Cmd.Flags().StringVar(&SocketPath, "socket", "/var/run/kubefwd.sock", "Unix socket path to listen on")
}
