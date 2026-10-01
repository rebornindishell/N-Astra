import json
import logging
from typing import List
from config import config
from models.technology import TechnologyItem, TechnologyResult
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.nuclei_tool")


def detect_technologies_raw(
    target_urls: List[str],
    root_domain: str = "",
    timeout: int = 300,
) -> TechnologyResult:
    """
    Run Nuclei in technology detection mode (-tags tech) against target URLs.
    """
    if not target_urls:
        return TechnologyResult(root_domain=root_domain, total_targets_scanned=0, technologies=[])

    stdin_data = "\n".join(target_urls) + "\n"
    cmd = [
        config.nuclei_path,
        "-tags", "tech,technology",
        "-jsonl",
        "-silent",
        "-no-mhe",
        "-rate-limit", "100",
    ]

    effective_timeout = max(timeout, int(len(target_urls) * 2) + 60)
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data)

    if not result.is_success and not result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"nuclei tech detection failed: {err_detail}")
        return TechnologyResult(
            root_domain=root_domain,
            total_targets_scanned=len(target_urls),
            technologies=[],
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )

    tech_items: List[TechnologyItem] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            info = data.get("info", {})
            tech_name = info.get("name") or data.get("template-id") or "Unknown Tech"
            matched_at = data.get("matched-at") or data.get("host") or ""
            template_id = data.get("template-id")
            matcher_name = data.get("matcher-name")

            item = TechnologyItem(
                name=tech_name,
                target_url=matched_at,
                template_id=template_id,
                matcher_name=matcher_name,
            )
            tech_items.append(item)
        except json.JSONDecodeError as exc:
            logger.warning(f"Failed to parse nuclei JSON line: {exc}")
            continue

    logger.info(f"nuclei detected {len(tech_items)} technology signatures across {len(target_urls)} targets")

    return TechnologyResult(
        root_domain=root_domain,
        total_targets_scanned=len(target_urls),
        technologies=tech_items,
        duration_seconds=result.duration_seconds,
    )


def detect_technologies(target_urls_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs Nuclei technology fingerprinting against target URLs.
    
    Args:
        target_urls_json: JSON array or newline-separated list of target HTTP(S) URLs.
        root_domain: Root target domain.
        
    Returns:
        JSON string containing the structured TechnologyResult.
    """
    targets: List[str] = []
    try:
        parsed = json.loads(target_urls_json)
        if isinstance(parsed, list):
            targets = [str(x) for x in parsed]
        else:
            targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]
    except Exception:
        targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]

    res = detect_technologies_raw(targets, root_domain=root_domain)
    return res.model_dump_json()
