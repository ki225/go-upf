package factory

import (
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/asaskevich/govalidator"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v2"

	"github.com/free5gc/go-upf/internal/logger"
)

// TODO: Support configuration update from REST api
func InitConfigFactory(f string, cfg *Config) error {
	if f == "" {
		// Use default config path
		f = UpfDefaultConfigPath
	}

	if content, err := os.ReadFile(f); err != nil {
		return errors.Errorf("[Factory] %+v", err)
	} else {
		logger.CfgLog.Infof("Read config from [%s]", f)
		if yamlErr := yaml.Unmarshal(content, cfg); yamlErr != nil {
			return errors.Errorf("[Factory] %+v", yamlErr)
		}
	}

	return nil
}

func ReadConfig(cfgPath string) (*Config, error) {
	cfg := &Config{}
	err := InitConfigFactory(cfgPath, cfg)
	if err != nil {
		return nil, errors.Errorf("ReadConfig [%s] Error: %+v", cfgPath, err)
	}

	govalidator.TagMap["cidr"] = govalidator.Validator(func(str string) bool {
		return govalidator.IsCIDR(str)
	})
	_, err = govalidator.ValidateStruct(cfg)
	if err != nil {
		logger.CfgLog.Errorf("[-- PLEASE REFER TO SAMPLE CONFIG FILE COMMENTS --]")
		return nil, err
	}

	_, err = net.ResolveIPAddr("ip4", cfg.Pfcp.NodeID)
	if err != nil {
		return nil, errors.Errorf("cfg.Pfcp.NodeID[%s] can't be resolved", cfg.Pfcp.NodeID)
	}
	if err := cfg.Pfcp.validateSMFSets(); err != nil {
		return nil, err
	}
	if _, err := cfg.UEIPv4Pools(); err != nil {
		return nil, err
	}

	cfg.Print()
	return cfg, nil
}

// UEIPv4Pools returns the configured DHCP-independent pools for PFCP allocation.
func (c *Config) UEIPv4Pools() (map[string]netip.Prefix, error) {
	pools := make(map[string]netip.Prefix)
	for _, dnn := range c.DnnList {
		if dnn.UEIPv4Pool == "" {
			if dnn.UEIPv4PoolIdentity != "" {
				return nil, errors.Errorf("dnnList: UE IPv4 pool identity requires a pool for %q", dnn.Dnn)
			}
			continue
		}
		if len(dnn.UEIPv4PoolIdentity) > 255 || (dnn.UEIPv4PoolIdentity == "" && len(dnn.Dnn) > 255) {
			return nil, errors.Errorf("dnnList: UE IPv4 pool identity exceeds 255 bytes for %q", dnn.Dnn)
		}
		pool, err := netip.ParsePrefix(dnn.UEIPv4Pool)
		network, netErr := netip.ParsePrefix(dnn.Cidr)
		if err != nil || netErr != nil || !pool.Addr().Is4() || !network.Addr().Is4() ||
			pool.Bits() < network.Bits() || pool.Bits() > 30 || !network.Contains(pool.Masked().Addr()) {
			return nil, errors.Errorf("dnnList: invalid UE IPv4 pool %q for %q", dnn.UEIPv4Pool, dnn.Dnn)
		}
		for name, existing := range pools {
			if name == dnn.Dnn || existing.Overlaps(pool) {
				return nil, errors.Errorf("dnnList: overlapping or duplicate UE IPv4 pools for %q and %q", name, dnn.Dnn)
			}
		}
		pools[dnn.Dnn] = pool.Masked()
	}
	return pools, nil
}

func (p *Pfcp) validateSMFSets() error {
	if p.SMFSetReportFailover && len(p.SMFSets) == 0 {
		return errors.New("pfcp.smfSetReportFailover requires configured SMF Sets")
	}
	if p.TakeoverEnterpriseID == 10415 || (p.TakeoverEnterpriseID != 0 && len(p.SMFSets) == 0) {
		return errors.New("pfcp.takeoverEnterpriseId requires a non-3GPP enterprise ID and configured SMF Sets")
	}
	peers := make(map[string]bool)
	addresses := make(map[netip.Addr]bool)
	for set, members := range p.SMFSets {
		if set != strings.ToLower(set) || !strings.Contains(set, ".") ||
			strings.HasSuffix(set, ".") || !govalidator.IsDNSName(set) || len(members) == 0 {
			return errors.Errorf("pfcp.smfSets: invalid SMF Set %q", set)
		}
		for nodeID, address := range members {
			ip, err := netip.ParseAddr(address)
			if nodeID == "" || err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
				return errors.Errorf("pfcp.smfSets: invalid member %q at %q in %q", nodeID, address, set)
			}
			if peers[nodeID] {
				return errors.Errorf("pfcp.smfSets: Node ID %q belongs to multiple sets", nodeID)
			}
			if addresses[ip] {
				return errors.Errorf("pfcp.smfSets: address %s belongs to multiple Node IDs", ip)
			}
			peers[nodeID] = true
			addresses[ip] = true
		}
	}
	return nil
}
