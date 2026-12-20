# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/gaogaotiantian/viztracer/blob/master/NOTICE.txt

import gzip
import json
import re
from types import TracebackType
from typing import Any, BinaryIO, cast

from viztracer.snaptrace import Tracer

from . import __version__
from .report_builder import ReportBuilder


class ReportWriter:
    """Stream trace fragments into a JSON or gzip report."""

    def __init__(self, path: str, file_info: bool = True) -> None:
        self.file = gzip.open(path, "wb") if path.endswith(".gz") else open(path, "wb")
        self.file.write(b'{"traceEvents":[')
        self.file_info = file_info
        self.first = True
        self.viztracer_metadata: dict[str, Any] | None = None
        self.functions: dict[str, list | None] = {}

    def __enter__(self) -> "ReportWriter":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            if exc_type is None:
                metadata = self.viztracer_metadata or {}
                metadata["version"] = __version__
                self.file.write(b'],"viztracer_metadata":')
                self.file.write(json.dumps(metadata).encode("utf-8"))
                if self.file_info:
                    files: dict[str, list] = {}
                    functions = {}
                    for name, location in self.functions.items():
                        if location is None:
                            match = re.match(r".*\((.*):([0-9]*)\)", name)
                            if match is None:
                                continue
                            path, lineno = match.group(1), int(match.group(2))
                        else:
                            path, lineno = location
                        if path not in files:
                            content = ReportBuilder.get_source_from_filename(path)
                            if content is None:
                                continue
                            files[path] = [content, content.count("\n")]
                        functions[name] = [path, lineno]
                    self.file.write(b',"metadata":{"viztracer_file_info":')
                    self.file.write(
                        json.dumps({"files": files, "functions": functions}).encode(
                            "utf-8"
                        )
                    )
                    self.file.write(b"}")
                self.file.write(b"}")
        finally:
            self.file.close()

    def _separator(self) -> None:
        if self.first:
            self.first = False
        else:
            self.file.write(b",")

    def _add_metadata(self, metadata: dict, functions: dict) -> None:
        if self.viztracer_metadata is None:
            self.viztracer_metadata = dict(metadata)
        if self.file_info:
            for name, location in functions.items():
                if location is not None or name not in self.functions:
                    self.functions[name] = location

    def add_dump(
        self, tracer: Tracer, pid: int, process_name: str, metadata: dict
    ) -> dict:
        self._separator()
        result = tracer.dump(cast(BinaryIO, self.file), pid, process_name)
        metadata = {**metadata, "overflow": result["overflow"]}
        self._add_metadata(metadata, result["functions"])
        return result

    def add_events(self, events: list[dict], metadata: dict) -> None:
        functions: dict[str, None] = {}
        for event in events:
            self._separator()
            self.file.write(json.dumps(event).encode("utf-8"))
            if self.file_info and event["ph"] == "X":
                functions[event["name"]] = None
        self._add_metadata(metadata, functions)
