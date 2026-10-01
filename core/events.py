# Re-export EventStreamManager and event_bus for backwards compatibility and clean architecture
from server.events import event_bus, EventStreamManager

__all__ = ["event_bus", "EventStreamManager"]
