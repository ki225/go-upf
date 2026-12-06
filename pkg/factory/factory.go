package factory

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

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

	cfg.Print()
	return cfg, nil
}

func (p *Pfcp) validateSMFSets() error {
	if p.SMFSetHeartbeatInterval != 0 && (!p.SMFSetReportFailover || p.SMFSetHeartbeatInterval < time.Second) {
		return errors.New("pfcp.smfSetHeartbeatInterval requires Report failover and an interval of at least 1s")
	}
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
