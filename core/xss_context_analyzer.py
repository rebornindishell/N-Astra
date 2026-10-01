"""
XSS Context Analyzer & Probe-First Reflection Engine
Inspired by akha-xss context analysis architecture.

Analyzes how harmless canary strings are reflected within an HTTP response
to determine the precise DOM injection context (HTML body, attribute value,
JavaScript string, URL attribute, or HTML comment) and tests which boundary-breaking
characters (<, >, ", ', `, /) are safely filtered vs. unescaped.
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple, Set


class XSSContextType(str, Enum):
    HTML = "html"
    ATTRIBUTE = "attribute"
    JAVASCRIPT = "javascript"
    URL = "url"
    CSS = "css"
    COMMENT = "comment"
    NONE = "none"


SAFE_CONTAINERS = frozenset({"textarea", "title", "noscript", "xmp", "plaintext", "style"})
URL_ATTRIBUTES = frozenset({"href", "src", "action", "formaction", "data", "poster"})
EVENT_HANDLER_RE = re.compile(r"^on[a-z]+$", re.IGNORECASE)

PROBE_CHARS = ['"', "'", "<", ">", "`", "/", ";", "(", ")"]


@dataclass
class XSSReflectionContext:
    context_type: XSSContextType
    enclosing_tag: str = ""
    attribute_name: str = ""
    quote_char: str = ""  # '"', "'", '`', or empty
    in_safe_container: bool = False
    is_event_handler: bool = False
    unescaped_chars: Set[str] = field(default_factory=set)
    reflected_snippet: str = ""


class XSSContextAnalyzer:
    """
    Parses response HTML around a reflected canary string to determine
    the exact injection context and allowable breakout characters.
    """

    @staticmethod
    def analyze_reflection(response_html: str, canary: str) -> Optional[XSSReflectionContext]:
        if not response_html or canary not in response_html:
            return None

        # Capture reflection snippet
        idx = response_html.find(canary)
        start = max(0, idx - 80)
        end = min(len(response_html), idx + len(canary) + 80)
        snippet = response_html[start:end]

        preceding = response_html[:idx]
        following = response_html[idx + len(canary):]

        # 1. Check if inside HTML comment <!-- ... canary ... -->
        last_comment_open = preceding.rfind("<!--")
        last_comment_close = preceding.rfind("-->")
        if last_comment_open != -1 and (last_comment_close == -1 or last_comment_open > last_comment_close):
            return XSSReflectionContext(
                context_type=XSSContextType.COMMENT,
                reflected_snippet=snippet,
            )

        # 2. Check if inside <script> ... canary ... </script>
        last_script_open = preceding.rfind("<script")
        last_script_close = preceding.rfind("</script")
        if last_script_open != -1 and (last_script_close == -1 or last_script_open > last_script_close):
            # Inside JavaScript block - determine quote character
            quote_type = ""
            for char in reversed(preceding):
                if char in ('"', "'", "`"):
                    quote_type = char
                    break
                elif char in (";", "\n", "{", "}"):
                    break
            return XSSReflectionContext(
                context_type=XSSContextType.JAVASCRIPT,
                enclosing_tag="script",
                quote_char=quote_type,
                reflected_snippet=snippet,
            )

        # 3. Check if inside an HTML tag: <tag ... canary ... >
        last_tag_open = preceding.rfind("<")
        last_tag_close = preceding.rfind(">")
        if last_tag_open != -1 and (last_tag_close == -1 or last_tag_open > last_tag_close):
            tag_text = preceding[last_tag_open:]
            tag_match = re.match(r"<([a-zA-Z0-9]+)", tag_text)
            tag_name = tag_match.group(1).lower() if tag_match else ""

            # Check attribute name
            attr_match = re.search(r"([a-zA-Z0-9\-:_]+)\s*=\s*['\"]?[^'\">]*$", tag_text)
            attr_name = attr_match.group(1).lower() if attr_match else ""

            # Determine quote type
            quote_type = '"' if tag_text.endswith('"') else ("'" if tag_text.endswith("'") else "")

            is_url_attr = attr_name in URL_ATTRIBUTES
            is_event = bool(EVENT_HANDLER_RE.match(attr_name))

            c_type = XSSContextType.URL if is_url_attr else (
                XSSContextType.JAVASCRIPT if is_event else XSSContextType.ATTRIBUTE
            )

            return XSSReflectionContext(
                context_type=c_type,
                enclosing_tag=tag_name,
                attribute_name=attr_name,
                quote_char=quote_type,
                is_event_handler=is_event,
                reflected_snippet=snippet,
            )

        # 4. Check if inside safe non-rendering containers: <textarea>, <title>, etc.
        for sc in SAFE_CONTAINERS:
            sc_open = preceding.rfind(f"<{sc}")
            sc_close = preceding.rfind(f"</{sc}")
            if sc_open != -1 and (sc_close == -1 or sc_open > sc_close):
                return XSSReflectionContext(
                    context_type=XSSContextType.HTML,
                    enclosing_tag=sc,
                    in_safe_container=True,
                    reflected_snippet=snippet,
                )

        # 5. Default: Body HTML reflection
        return XSSReflectionContext(
            context_type=XSSContextType.HTML,
            reflected_snippet=snippet,
        )

    @staticmethod
    def test_character_sanitization(
        response_html: str, probe_token: str
    ) -> Set[str]:
        """
        Given a probe where special characters were injected: e.g. token + "'\"<>;/()"
        identifies which characters survived unescaped in the reflection.
        """
        unescaped = set()
        if not response_html or probe_token not in response_html:
            return unescaped

        idx = response_html.find(probe_token)
        after_probe = response_html[idx + len(probe_token): idx + len(probe_token) + 30]

        for char in PROBE_CHARS:
            if char in after_probe:
                unescaped.add(char)

        return unescaped
