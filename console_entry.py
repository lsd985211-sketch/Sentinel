"""Fast repeat launch before loading Tk, mail, history or device libraries."""
import sentinel_paths
from sentinel_desktop import DesktopEvents

if __name__ == "__main__":
    channel = DesktopEvents(sentinel_paths.data_root())
    if channel.claim():
        try:
            import sentinel_console
            raise SystemExit(sentinel_console.main(channel))
        finally:
            channel.close()
