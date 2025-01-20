package policy

import (
    "fmt"
    "os"

    "gopkg.in/yaml.v3"
)

type YamlNetworkPolicy struct {
    IP       string   `yaml:"ip"`
    Port     int      `yaml:"port"`
    Protocol int      `yaml:"protocol"`
    Flags    []string `yaml:"flags"`
    UID      []int    `yaml:"uid"`
}

type YamlFilePolicy struct {
    Path  string   `yaml:"path"`
    Flags []string `yaml:"flags"`
    UID   []int    `yaml:"uid"`
}

type YamlProcessPolicy struct {
    Comm  string   `yaml:"comm"`
    Flags []string `yaml:"flags"`
    UID   []int    `yaml:"uid"`
}

type YamlLsmPolicy struct {
    File    []YamlFilePolicy    `yaml:"file"`
    Network []YamlNetworkPolicy `yaml:"network"`
    Process []YamlProcessPolicy `yaml:"process"`
}

type YamlTracepointPolicy struct {
    Syscalls []string `yaml:"syscalls"`
}

type YamlContainerPolicy struct {
    ContainerName    string              `yaml:"container_name"`
    RawTpPolicy      bool                `yaml:"raw_tp_policy"`
    LsmPolicies      YamlLsmPolicy       `yaml:"lsm_policies"`
    TracepointPolicy YamlTracepointPolicy `yaml:"tracepoint_policy"`
}

type YamlPolicy struct {
    ApiVersion string               `yaml:"api_version"`
    Name       string               `yaml:"name"`
    Containers []YamlContainerPolicy `yaml:"containers"`
}

// LoadYamlPolicy reads the YAML file at `path` and unmarshals it into YamlPolicy.
func LoadYamlPolicy(path string) (*YamlPolicy, error) {
    data, err := os.ReadFile(path)
    if err != nil {
        return nil, fmt.Errorf("readFile error: %w", err)
    }
    var pol YamlPolicy
    if err := yaml.Unmarshal(data, &pol); err != nil {
        return nil, fmt.Errorf("yaml unmarshal: %w", err)
    }
    return &pol, nil
}
