package e2e

import (
	"context"
	"os"
	"time"

	"github.com/moby/moby/api/types/container"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/testcontainers/testcontainers-go"
)

var _ = Describe("Exit on unhealthy", Label("e2e"), func() {
	var blocky testcontainers.Container

	BeforeEach(func(ctx context.Context) {
		confFile := createTempFile(
			"upstreams:",
			"  init:",
			"    strategy: fast",
			"  groups:",
			"    default:",
			"      - 192.0.2.1",
		)
		Expect(os.Chmod(confFile, modeWorldReadable)).Should(Succeed())

		req := buildBlockyContainerRequest(confFile)
		// Docker can't copy files into a container with a read-only root filesystem,
		// so the config is mounted instead.
		req.Files = nil
		req.Env = map[string]string{"BLOCKY_EXIT_ON_UNHEALTHY": "2"}

		baseConfigModifier := req.ConfigModifier
		req.ConfigModifier = func(c *container.Config) {
			baseConfigModifier(c)
			// Once the container is healthy, only the test itself runs healthchecks:
			// a successful one in between would reset the number of failures.
			c.Healthcheck.Interval = time.Hour
		}

		baseHostConfigModifier := req.HostConfigModifier
		req.HostConfigModifier = func(hc *container.HostConfig) {
			baseHostConfigModifier(hc)
			hc.Binds = append(hc.Binds, confFile+":/app/config.yml:ro")
			hc.ReadonlyRootfs = true
			hc.RestartPolicy = container.RestartPolicy{Name: container.RestartPolicyUnlessStopped}
		}

		var err error

		blocky, err = startContainerWithNetwork(ctx, req, "blocky", getRandomNetwork(ctx))
		Expect(err).Should(Succeed())
	})

	It("restarts through the restart policy when the threshold is reached", func(ctx context.Context) {
		// nothing listens on this port
		failingHealthcheck := []string{"/app/blocky", "healthcheck", "-p", "9999"}

		By("staying up below the threshold", func() {
			code, _, err := blocky.Exec(ctx, failingHealthcheck)
			Expect(err).Should(Succeed())
			Expect(code).ShouldNot(BeZero())

			Consistently(func(g Gomega) {
				info, err := blocky.Inspect(ctx)
				g.Expect(err).Should(Succeed())
				g.Expect(info.RestartCount).Should(BeZero())
				g.Expect(info.State.Running).Should(BeTrue())
			}, "2s", "200ms").Should(Succeed())
		})

		By("restarting at the threshold", func() {
			// The container can end before the result of the command is read.
			_, _, _ = blocky.Exec(ctx, failingHealthcheck)

			Eventually(func(g Gomega) {
				info, err := blocky.Inspect(ctx)
				g.Expect(err).Should(Succeed())
				g.Expect(info.RestartCount).Should(Equal(1))
				g.Expect(info.State.Running).Should(BeTrue())
				g.Expect(info.State.Health).ShouldNot(BeNil())
				g.Expect(info.State.Health.Status).Should(Equal(container.Healthy))
			}, startupTimeout, "200ms").Should(Succeed())
		})
	})
})
