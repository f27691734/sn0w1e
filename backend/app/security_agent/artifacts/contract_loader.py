import hashlib

import yaml
from yaml.tokens import AliasToken, AnchorToken, TagToken

from ..core.errors import AgentError
from .contracts import ArtifactContract


class StrictLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise ValueError("Duplicate or non-string YAML key")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def load_yaml(text):
    if len(text.encode()) > 65536 or any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in yaml.scan(text)):
        raise ValueError("Unsafe YAML structure")
    return yaml.load(text, Loader=StrictLoader)


def contract(loader, phase):
    try:
        raw = loader.read_owned(loader.root, f"contracts/phase-{int(phase)}-contract.yaml")
        value = ArtifactContract.model_validate(load_yaml(raw))
        if value.phase != phase:
            raise ValueError()
        return value, hashlib.sha256(raw.encode()).hexdigest()
    except (AgentError, ValueError, yaml.YAMLError, RecursionError):
        raise AgentError("artifact_contract_invalid") from None
