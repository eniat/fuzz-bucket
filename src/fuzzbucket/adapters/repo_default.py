
from ..core.reporting import crawler_print
from ..runtime.ports import RepoService


class DefaultRepo(RepoService):
    """
        Wrapper for the crawl summary printed with -v (findings go through
        core/report.py)
    """
    def crawler_print(self, endpoints: list[dict] | None, forms: list[dict] | None,
                      output_to_file: bool = False, file_name: str = "crawler-output.txt") -> None:
        return crawler_print(endpoints, forms, output_to_file, file_name)
