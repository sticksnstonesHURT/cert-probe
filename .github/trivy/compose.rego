# METADATA
# title: Require restricted Cert Probe Compose services
# description: Reject missing service definitions and explicit privilege or host isolation overrides.
# custom:
#   id: CP001
#   severity: HIGH
#   input:
#     selector:
#       - type: yaml
package certprobe.compose

import rego.v1

deny contains "Expected a cert-probe service mapping" if {
    not is_object(input.services["cert-probe"])
}

# Overlays can omit settings inherited from the base file.
deny contains msg if {
    some name, service in input.services
    some key, expected in {"privileged": false, "read_only": true, "cap_add": [], "devices": []}
    service[key] != expected
    msg := sprintf("%s: unsafe %s override", [name, key])
}

deny contains msg if {
    some name, service in input.services
    some key in {"network_mode", "pid", "ipc"}
    service[key] == "host"
    msg := sprintf("%s: host %s is forbidden", [name, key])
}

volume_source(v) := split(v, ":")[0] if is_string(v)
volume_source(v) := v.source if is_object(v)

deny contains msg if {
    some name, service in input.services
    some volume in service.volumes
    endswith(volume_source(volume), "docker.sock")
    msg := sprintf("%s: Docker socket mount is forbidden", [name])
}

deny contains msg if {
    some name, service in input.services
    split(sprintf("%v", [service.user]), ":")[0] in {"0", "root"}
    msg := sprintf("%s: explicit root user is forbidden", [name])
}

deny contains msg if {
    some name, service in input.services
    endswith(service.image, ":latest")
    msg := sprintf("%s: explicit latest tag is forbidden", [name])
}
