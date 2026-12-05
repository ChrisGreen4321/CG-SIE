"""Market intelligence: watch the SIEM market, measure CG-SIE against it, and
close capability gaps automatically where it is safe to do so."""
from .. import registry

registry.provides("market.self_evolution", "market")
