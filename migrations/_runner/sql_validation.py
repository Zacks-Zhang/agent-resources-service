from __future__ import annotations

import re

DOLLAR_QUOTE_PATTERN = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
SQL_WORD_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
TRANSACTION_CONTROL = {
    "ABORT",
    "BEGIN",
    "COMMIT",
    "END",
    "RELEASE",
    "ROLLBACK",
    "SAVEPOINT",
    "START",
}


class MigrationSqlError(Exception):
    """Migration SQL contains commands owned by the runner."""


def error_location(sql: str, index: int) -> str:
    line = len(re.findall(r"\r\n|\r|\n", sql[:index])) + 1
    previous_newline = max(sql.rfind("\n", 0, index), sql.rfind("\r", 0, index))
    return f"line {line}, column {index - previous_newline}"


class SqlScanner:
    def __init__(self, sql: str) -> None:
        self.sql = sql
        self.index = 0
        self.state = "normal"
        self.dollar_quote = ""
        self.escape_string = False
        self.block_depth = 0
        self.statement_start = True
        self.after_prepare = False

    @property
    def char(self) -> str:
        return self.sql[self.index]

    @property
    def following(self) -> str:
        return self.sql[self.index + 1] if self.index + 1 < len(self.sql) else ""

    def scan(self) -> None:
        while self.index < len(self.sql):
            if self.consume_newline():
                continue
            if self.state == "normal":
                self.consume_normal()
            else:
                self.consume_non_normal()

    def consume_newline(self) -> bool:
        if self.char not in "\r\n":
            return False
        if self.state == "line_comment":
            self.state = "normal"
        self.index += 1
        return True

    def consume_non_normal(self) -> None:
        if self.state == "line_comment":
            self.index += 1
        elif self.state == "block_comment":
            self.consume_block_comment()
        elif self.state == "single_quote":
            self.consume_single_quote()
        elif self.state == "double_quote":
            self.consume_double_quote()
        else:
            self.consume_dollar_body()

    def consume_block_comment(self) -> None:
        if self.char == "/" and self.following == "*":
            self.block_depth += 1
            self.index += 2
        elif self.char == "*" and self.following == "/":
            self.block_depth -= 1
            self.index += 2
            if self.block_depth == 0:
                self.state = "normal"
        else:
            self.index += 1

    def consume_single_quote(self) -> None:
        if self.char == "\\":
            if not self.escape_string:
                self.fail("backslash in a plain string; use an explicit E string")
            if self.following:
                self.index += 2
                return
        if self.char == "'" and self.following == "'":
            self.index += 2
            return
        if self.char == "'":
            self.state = "normal"
        self.index += 1

    def consume_double_quote(self) -> None:
        if self.char == '"' and self.following == '"':
            self.index += 2
            return
        if self.char == '"':
            self.state = "normal"
        self.index += 1

    def consume_dollar_body(self) -> None:
        if self.sql.startswith(self.dollar_quote, self.index):
            self.index += len(self.dollar_quote)
            self.state = "normal"
        else:
            self.index += 1

    def consume_normal(self) -> None:
        if self.char == "\\":
            self.fail("unquoted backslash or psql meta command")
        elif self.consume_comment():
            return
        elif self.char == ";":
            self.statement_start = True
            self.after_prepare = False
            self.index += 1
        elif self.char.isspace():
            self.index += 1
        elif not self.consume_quote() and not self.consume_dollar_quote():
            self.consume_token()

    def consume_comment(self) -> bool:
        if self.char == "-" and self.following == "-":
            self.state = "line_comment"
        elif self.char == "/" and self.following == "*":
            self.state = "block_comment"
            self.block_depth = 1
        else:
            return False
        self.index += 2
        return True

    def consume_quote(self) -> bool:
        if self.char not in "'\"":
            return False
        if self.char == "'":
            self.state = "single_quote"
            self.escape_string = self.is_escape_string()
        else:
            self.state = "double_quote"
        self.leave_statement()
        self.index += 1
        return True

    def is_escape_string(self) -> bool:
        previous = self.sql[self.index - 1] if self.index else ""
        before_previous = self.sql[self.index - 2] if self.index > 1 else ""
        return previous in "eE" and not (before_previous.isalnum() or before_previous in "_$")

    def consume_dollar_quote(self) -> bool:
        match = DOLLAR_QUOTE_PATTERN.match(self.sql, self.index)
        if match is None:
            return False
        self.dollar_quote = match.group(0)
        self.state = "dollar_quote"
        self.leave_statement()
        self.index = match.end()
        return True

    def consume_token(self) -> None:
        match = SQL_WORD_PATTERN.match(self.sql, self.index)
        if match is None:
            self.leave_statement()
            self.index += 1
            return
        self.validate_word(match.group(0).upper())
        self.index = match.end()

    def validate_word(self, word: str) -> None:
        if self.statement_start and word in TRANSACTION_CONTROL:
            self.fail(f"transaction control {word}")
        if self.after_prepare and word == "TRANSACTION":
            self.fail("transaction control PREPARE TRANSACTION")
        self.after_prepare = self.statement_start and word == "PREPARE"
        self.statement_start = False

    def leave_statement(self) -> None:
        self.statement_start = False
        self.after_prepare = False

    def fail(self, description: str) -> None:
        location = error_location(self.sql, self.index)
        raise MigrationSqlError(f"{description} at {location} is not allowed")


def validate_migration_sql(sql: str) -> None:
    """Reject psql commands and transaction control outside SQL literals/comments."""

    SqlScanner(sql).scan()
