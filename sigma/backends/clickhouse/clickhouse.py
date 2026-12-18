from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import (
    SigmaFeatureNotSupportedByBackendError,
    SigmaConfigurationError,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.conversion.base import TextQueryBackend
from sigma.conditions import (
    ConditionItem,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionValueExpression,
    ConditionFieldEqualsValueExpression,
)
from sigma.types import (
    CompareOperators,
    SigmaCompareExpression,
    SigmaString,
    SpecialChars,
    TimestampPart,
)
from sigma.correlations import (
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationTypeLiteral,
)

import re
import yaml
from typing import ClassVar, Dict, List, Optional, Pattern, Tuple, Type, Union, Any


class ClickhouseBackend(TextQueryBackend):
    """ClickHouse backend."""

    name: ClassVar[str] = "ClickHouse backend"
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain ClickHouse SQL queries",
        "clickdetect": "ClickDetect rule format",
    }
    requires_pipeline: ClassVar[bool] = False

    correlation_methods: ClassVar[Optional[Dict[str, str]]] = {
        "default": "Default ClickHouse correlation using subqueries and aggregate functions",
    }

    precedence: ClassVar[
        tuple[Type[ConditionItem], Type[ConditionItem], Type[ConditionItem]]
    ] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    parenthesize: bool = True
    group_expression: ClassVar[Optional[str]] = "({expr})"

    token_separator: str = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="

    # ClickHouse quotes identifiers with backticks (same as MySQL)
    field_quote: ClassVar[Optional[Optional[str]]] = "`"
    field_quote_pattern: ClassVar[Optional[Pattern]] = re.compile("^[a-zA-Z0-9_]*$")
    field_quote_pattern_negation: ClassVar[bool] = True

    str_quote: ClassVar[str] = "'"
    escape_char: ClassVar[Optional[str]] = "\\"
    wildcard_multi: ClassVar[Optional[str]] = "%"
    wildcard_single: ClassVar[Optional[str]] = "_"
    add_escaped: ClassVar[str] = "\\"
    bool_values: ClassVar[Dict[bool, Optional[Optional[str]]]] = {
        True: "true",
        False: "false",
    }

    # ClickHouse ILIKE is case-insensitive (Sigma default), LIKE is case-sensitive.
    # No ESCAPE keyword needed; backslash is the default escape character.
    startswith_expression: ClassVar[Optional[Optional[str]]] = (
        "{field} ILIKE '{value}%'"
    )
    endswith_expression: ClassVar[Optional[Optional[str]]] = "{field} ILIKE '%{value}'"
    contains_expression: ClassVar[Optional[str]] = "{field} ILIKE '%{value}%'"
    wildcard_match_expression: ClassVar[Optional[str]] = "{field} ILIKE '{value}'"

    # Field existence
    field_exists_expression: ClassVar[Optional[str]] = "isNotNull({field})"
    field_not_exists_expression: ClassVar[Optional[str]] = "isNull({field})"

    # Regular expressions use match() in ClickHouse
    re_expression: ClassVar[Optional[str]] = "match({field}, '{regex}')"
    re_escape_char: ClassVar[str] = ""
    re_escape: ClassVar[list[str]] = []
    re_escape_escape_char: bool = True
    re_flag_prefix: bool = True

    # Case-sensitive: LIKE is case-sensitive in ClickHouse for ASCII.
    # Fallback uses match() regex which is always case-sensitive.
    case_sensitive_startswith_expression: ClassVar[Optional[Optional[str]]] = None
    case_sensitive_endswith_expression: ClassVar[Optional[Optional[str]]] = None
    case_sensitive_contains_expression: ClassVar[Optional[Optional[str]]] = None
    case_sensitive_match_expression: ClassVar[Optional[str]] = (
        "match({field}, '{regex}')"
    )

    # CIDR: ClickHouse has native isIPAddressInRange()
    cidr_expression: ClassVar[Optional[str]] = "isIPAddressInRange({field}, '{value}')"

    compare_op_expression: ClassVar[Optional[str]] = "{field} {operator} {value}"

    compare_operators: ClassVar[Optional[dict[CompareOperators, str]]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
        SigmaCompareExpression.CompareOperators.NEQ: "!=",
    }

    field_equals_field_expression: ClassVar[Optional[Optional[str]]] = (
        "{field1}={field2}"
    )
    field_equals_field_startswith_expression: ClassVar[Optional[Optional[str]]] = (
        "{field1} ILIKE {field2} || '%'"
    )
    field_equals_field_endswith_expression: ClassVar[Optional[Optional[str]]] = (
        "{field1} ILIKE '%' || {field2}"
    )
    field_equals_field_contains_expression: ClassVar[Optional[Optional[str]]] = (
        "{field1} ILIKE '%' || {field2} || '%'"
    )
    field_equals_field_escaping_quoting: Tuple[bool, bool] = (True, True)

    # ClickHouse timestamp functions: toHour(), toMinute(), toDayOfMonth(), etc.
    field_timestamp_part_expression: ClassVar[Optional[Optional[str]]] = (
        "{timestamp_part}({field})"
    )
    timestamp_part_mapping: ClassVar[Optional[Dict[TimestampPart, str]]] = {
        TimestampPart.MINUTE: "toMinute",
        TimestampPart.HOUR: "toHour",
        TimestampPart.DAY: "toDayOfMonth",
        TimestampPart.WEEK: "toISOWeek",
        TimestampPart.MONTH: "toMonth",
        TimestampPart.YEAR: "toYear",
    }

    field_null_expression: ClassVar[Optional[str]] = "isNull({field})"

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    field_in_list_expression: ClassVar[Optional[str]] = "{field} {op} ({list})"
    or_in_operator: ClassVar[Optional[str]] = "IN"
    list_separator: ClassVar[Optional[str]] = ", "

    deferred_start: ClassVar[Optional[str]] = ""
    deferred_separator: ClassVar[Optional[str]] = ""
    deferred_only_query: ClassVar[str] = ""

    # ========== Correlation Rule Templates ==========

    correlation_search_single_rule_expression: ClassVar[Optional[str]] = (
        "SELECT * FROM logs WHERE {query}{normalization}"
    )
    correlation_search_multi_rule_expression: ClassVar[Optional[str]] = "{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[Optional[str]] = (
        "SELECT *, '{ruleid}' AS sigma_rule_id FROM logs WHERE {query}{normalization}"
    )
    correlation_search_multi_rule_query_expression_joiner: ClassVar[Optional[str]] = (
        " UNION ALL "
    )

    correlation_search_field_normalization_expression: ClassVar[Optional[str]] = (
        "{field} AS {alias}"
    )
    correlation_search_field_normalization_expression_joiner: ClassVar[
        Optional[str]
    ] = ", "

    timespan_seconds: ClassVar[bool] = True

    groupby_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": " GROUP BY {fields}",
    }
    groupby_field_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "{field}",
    }
    groupby_field_expression_joiner: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", ",
    }
    groupby_expression_nofield: ClassVar[Optional[Dict[str, str]]] = {
        "default": "",
    }

    # Correlation queries honour the rule's timespan with a sliding window. Every matching
    # event closes a window of `timespan` that ends at that event (window `sigma_window`, built
    # in convert_correlation_rule_from_template), and a window function computes the metric
    # over it as `sigma_metric`. The outer query keeps, per group-by key, the window with the
    # largest metric (the peak window) and applies the rule's condition to that peak, so
    # `gte: 10` means "some window held 10 or more" and `lt: 10` means "no window held 10".
    # first_event and last_event are the first and last event of the peak window (the latest
    # one when several windows tie).
    windowed_correlation_query: ClassVar[str] = (
        "SELECT {select_fields}max(sigma_metric) AS {metric},"
        " argMax(sigma_window_start, (sigma_metric, {timestamp})) AS first_event,"
        " argMax({timestamp}, (sigma_metric, {timestamp})) AS last_event"
        " FROM (SELECT *{aggregate}, min({timestamp}) OVER sigma_window AS sigma_window_start"
        " FROM ({search}) AS subquery WHERE {order_key} IS NOT NULL"
        " WINDOW sigma_window AS ({window})) AS windowed"
        "{groupby} HAVING {having}{condition}"
    )

    event_count_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "event_count"),
    }
    event_count_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", count(*) OVER sigma_window AS sigma_metric",
    }
    event_count_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "event_count {op} {count}",
    }

    value_count_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "value_count"),
    }
    value_count_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", uniqExact({field}) OVER sigma_window AS sigma_metric",
    }
    value_count_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "value_count {op} {count}",
    }

    # temporal: the referenced rules must all match inside one window, in any order.
    temporal_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "rule_count"),
    }
    temporal_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", uniqExact(sigma_rule_id) OVER sigma_window AS sigma_metric",
    }
    temporal_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "rule_count {op} {count}",
    }

    # temporal_ordered: HAVING keeps groups whose first and last matching event are at most
    # `timespan` seconds apart. It does not check the order of the rules yet.
    temporal_ordered_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": "SELECT {select_fields}arrayStringConcat(groupArray(sigma_rule_id), ',') AS rule_sequence,"
        " uniqExact(sigma_rule_id) AS rule_count, min({timestamp}) AS first_event, max({timestamp}) AS last_event"
        " FROM ({search}) AS subquery{groupby} HAVING {having}{condition}"
        " AND toUnixTimestamp(last_event) - toUnixTimestamp(first_event) <= {timespan}",
    }
    temporal_ordered_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "",
    }
    temporal_ordered_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "rule_count {op} {count}",
    }

    value_sum_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "value_sum"),
    }
    value_sum_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", sum({field}) OVER sigma_window AS sigma_metric",
    }
    value_sum_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "value_sum {op} {count}",
    }

    value_avg_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "value_avg"),
    }
    value_avg_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", avg({field}) OVER sigma_window AS sigma_metric",
    }
    value_avg_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "value_avg {op} {count}",
    }

    value_percentile_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "value_percentile"),
    }
    value_percentile_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", quantile({percentile} / 100)({field}) OVER sigma_window AS sigma_metric",
    }
    value_percentile_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "value_percentile {op} {count}",
    }

    value_median_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "default": windowed_correlation_query.replace("{metric}", "value_median"),
    }
    value_median_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", median({field}) OVER sigma_window AS sigma_metric",
    }
    value_median_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "value_median {op} {count}",
    }

    correlation_condition_mapping: ClassVar[
        Optional[Dict[SigmaCorrelationConditionOperator, str]]
    ] = {
        SigmaCorrelationConditionOperator.LT: "<",
        SigmaCorrelationConditionOperator.LTE: "<=",
        SigmaCorrelationConditionOperator.GT: ">",
        SigmaCorrelationConditionOperator.GTE: ">=",
        SigmaCorrelationConditionOperator.EQ: "=",
        SigmaCorrelationConditionOperator.NEQ: "!=",
    }

    referenced_rules_expression: ClassVar[Optional[Dict[str, str]]] = {
        "default": "'{ruleid}'",
    }
    referenced_rules_expression_joiner: ClassVar[Optional[Dict[str, str]]] = {
        "default": ", ",
    }

    # unbound_value_str_expression: ClassVar[Optional[str]] = "ILIKE '%{value}%'"
    # unbound_value_num_expression: ClassVar[Optional[str]] = "ILIKE '%{value}%'"

    full_log: Optional[str]
    timestamp_field: str = "timestamp"
    # Sort key for correlation windows: milliseconds since the epoch as UInt64. The cast
    # returns NULL instead of throwing for a timestamp it cannot read, and the windowed
    # query drops those rows, so one malformed row cannot fail the whole correlation query.
    correlation_order_key: ClassVar[str] = (
        "toUInt64(toUnixTimestamp64Milli(accurateCastOrNull({timestamp}, 'DateTime64(3)')))"
    )

    # Sigma level to ClickDetect numeric risk score
    _level_map: ClassVar[Dict[str, int]] = {
        "informational": 1,
        "low": 3,
        "medium": 5,
        "high": 8,
        "critical": 10,
    }
 
    def __init__(
        self,
        processing_pipeline: Optional[ProcessingPipeline] = None,
        collect_errors: bool = False,
        table_name: str = "logs",
        full_log_column: Optional[str] = "full_log",
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        self.full_log = full_log_column
        self.state_defaults = {"table": table_name}

    def _resolve_table(self, processing_state: dict) -> str:
        table = processing_state.get("table", self.state_defaults["table"])
        return table

    def get_table(self, state: ConversionState) -> str:
        return self._resolve_table(state.processing_state)

    def convert_correlation_rule_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
    ) -> List[str]:
        """
        Override to inject {select_fields}, {window}, {having} and {timestamp} (the quoted
        timestamp_field). When GROUP BY is used, only the grouped fields are selected
        (ClickHouse requires selecting only grouped columns or aggregate expressions);
        without GROUP BY the query returns one row if any event matched, and no row otherwise.
        """
        from sigma.exceptions import SigmaConversionError

        template = (
            getattr(self, f"{correlation_type}_correlation_query")
            or self.default_correlation_query
        )
        if template is None:
            raise NotImplementedError(
                f"Correlation rule type '{correlation_type}' is not supported by backend."
            )

        if method not in template:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"Correlation method '{method}' is not supported by backend for correlation type '{correlation_type}'.",
            )

        search = self.convert_correlation_search(rule)
        # Correlation search templates hardcode `FROM logs`; substitute the
        # per-rule/pipeline table (state populated by apply() in convert_correlation_rule).
        table = self._resolve_table(self.last_processing_pipeline.state)
        search = search.replace("FROM logs WHERE", f"FROM {table} WHERE")

        group_fields = [self.escape_and_quote_field(f) for f in rule.group_by or []]
        select_fields = "".join(f"{f}, " for f in group_fields)
        partition = (
            f"PARTITION BY {', '.join(group_fields)} " if group_fields else ""
        )
        timespan = self.convert_timespan(rule.timespan, method)
        timestamp = self.escape_and_quote_field(self.timestamp_field)
        # Window frames are ordered by milliseconds since the epoch, so sub-second order is
        # kept. The cast accepts DateTime, DateTime64, ISO 8601 strings and Unix seconds.
        order_key = self.correlation_order_key.format(timestamp=timestamp)
        window = (
            f"{partition}ORDER BY {order_key} "
            f"RANGE BETWEEN {int(timespan) * 1000} PRECEDING AND CURRENT ROW"
        )
        # An aggregate without GROUP BY always returns one row; keep it only if an event matched.
        having = "" if group_fields else "count() > 0 AND "

        aggregate = self.convert_correlation_aggregation_from_template(
            rule, correlation_type, method, search
        )

        query = template[method].format(
            search=search,
            typing=self.convert_correlation_typing(rule),
            timespan=timespan,
            window=window,
            order_key=order_key,
            having=having,
            timestamp=timestamp,
            aggregate=aggregate,
            condition=self.convert_correlation_condition_from_template(
                rule.condition, rule.rules, correlation_type, method
            ),
            groupby=self.convert_correlation_aggregation_groupby_from_template(
                rule.group_by, method
            ),
            select_fields=select_fields,
        )

        return [query]

    def convert_value_str(
        self,
        s: SigmaString,
        state: ConversionState,
        no_quote: bool = False,
    ) -> str:
        """Convert a SigmaString into a plain string usable in a query."""
        converted = s.convert(
            escape_char=self.escape_char,
            wildcard_multi=self.wildcard_multi,
            wildcard_single=self.wildcard_single,
            add_escaped=self.add_escaped,
            filter_chars=self.filter_chars,
        )
        converted = converted.replace("'", "''")

        if self.decide_string_quoting(s) and not no_quote:
            return self.quote_string(converted)
        else:
            return converted

    def convert_value_re(
        self, r, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        r"""Escape a regex for a match() SQL string literal.

        The SQL literal parser eats one backslash layer before re2: '[^ \\]'
        reaches re2 as [^ \] -> escaped ] -> "missing ]". Double backslashes,
        then double quotes for the enclosing '...'.
        """
        regex = super().convert_value_re(r, state)
        return regex.replace("\\", "\\\\").replace("'", "''")

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = string value expressions."""
        try:
            # ILIKE/LIKE templates already embed single quotes around {value},
            # so we must skip the outer quoting from convert_value_str.
            remove_quote = True

            if (
                self.startswith_expression is not None
                and cond.value.endswith(SpecialChars.WILDCARD_MULTI)
                and not cond.value[:-1].contains_special()
            ):
                expr = self.startswith_expression
                value = cond.value[:-1]
            elif (
                self.endswith_expression is not None
                and cond.value.startswith(SpecialChars.WILDCARD_MULTI)
                and not cond.value[1:].contains_special()
            ):
                expr = self.endswith_expression
                value = cond.value[1:]
            elif (
                self.contains_expression is not None
                and cond.value.startswith(SpecialChars.WILDCARD_MULTI)
                and cond.value.endswith(SpecialChars.WILDCARD_MULTI)
                and not cond.value[1:-1].contains_special()
            ):
                expr = self.contains_expression
                value = cond.value[1:-1]
            elif self.wildcard_match_expression is not None and (
                cond.value.contains_special()
                or self.wildcard_multi in cond.value
                or self.wildcard_single in cond.value
                or self.escape_char in cond.value
            ):
                expr = self.wildcard_match_expression
                value = cond.value
            else:
                expr = "{field}" + self.eq_token + "{value}"
                value = cond.value
                remove_quote = False

            converted = self.convert_value_str(value, state, no_quote=remove_quote)
            # LIKE/ILIKE patterns cross two backslash-eating layers: the SQL literal
            # parser and the LIKE parser. convert_value_str escapes only for LIKE, so a
            # literal '\' or escaped wildcard (\%, \_) loses its backslash to the SQL
            # layer -> silent over-match. Double again for the SQL layer. The '=' branch
            # (remove_quote False) has no LIKE layer and keeps single escaping.
            if remove_quote:
                converted = converted.replace("\\", "\\\\")

            return expr.format(
                field=self.escape_and_quote_field(cond.field),
                value=converted,
            )
        except TypeError:  # pragma: no cover
            raise NotImplementedError(
                "Field equals string value expressions are not supported by the backend."
            )

    def finalize_query_default(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: str,
        index: int,
        state: ConversionState,
    ) -> Any:
        if isinstance(rule, SigmaCorrelationRule):
            return query
        return f"SELECT * FROM {self.get_table(state)} WHERE {query}"

    def finalize_query_clickdetect(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: str,
        index: int,
        state: ConversionState,
    ) -> Any:
        if isinstance(rule, SigmaCorrelationRule):
            sql_query = query
        else:
            sql_query = f"SELECT * FROM {self.get_table(state)} WHERE {query}"

        level_name = rule.level.name.lower() if rule.level else "informational"
        level_score = self._level_map.get(level_name, 0)

        return {
            "id": str(rule.id) if rule.id else "",
            "name": rule.title or "",
            "level": level_score,
            "size": ">0",
            "active": True,
            "author": [rule.author] if rule.author else [],
            "group": rule.logsource.product or ""
            if not isinstance(rule, SigmaCorrelationRule)
            else "",
            "tags": [str(tag) for tag in rule.tags] if rule.tags else [],
            "rule": sql_query,
        }

    def finalize_output_clickdetect(self, queries: List[Dict]) -> list[str]:
        return [
            yaml.dump(
                q,
                default_flow_style=False,
                allow_unicode=True,
                sort_keys=False,
                width=float("inf"),
            )
            for q in queries
        ]

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        if not self.full_log:
            raise SigmaFeatureNotSupportedByBackendError(
                "Value-only string expressions (i.e Full Text Search or 'keywords' search) are not supported by the backend."
            )

        return "hasToken({field}, {value})".format(
            field=self.full_log, value=self.convert_value_str(cond.value, state)
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:

        if not self.full_log:
            raise SigmaFeatureNotSupportedByBackendError(
                "Value-only number expressions (i.e Full Text Search or 'keywords' search) are not supported by the backend."
            )
        return "hasToken({field}, '{value}')".format(
            field=self.full_log,
            value=cond.value,
        )
