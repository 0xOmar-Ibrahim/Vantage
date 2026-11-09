"""Vantage core: the non-bypassable safety and state layer.

Nothing in `modules/` may probe a target without clearing `scope`, and no
finding may be exported without clearing `gate`. Both live here, in core, by
design — they cannot be overridden by a module.
"""
