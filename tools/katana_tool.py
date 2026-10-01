"""
Katana tool integration wrapper.
Delegates to tools.crawl_tools to maintain unified crawling and proxy support.
"""

from tools.crawl_tools import crawl_endpoints_raw, crawl_endpoints

__all__ = ["crawl_endpoints_raw", "crawl_endpoints"]
