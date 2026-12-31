"""Einsteigepunkt der Extension.

Blender lädt ``__init__.py`` und ruft ``register()``/``unregister()``.
Die eigentliche Arbeit liegt in ``main.py`` (mit ``bpy``); die reinen
Module daneben laufen auch außerhalb von Blender. Darum wird
``main`` erst beim Aufruf importiert (lazy), nicht beim Import des
Pakets — sonst ließe sich die reine Logik ohne Blender nicht laden.
"""


def register():
    from .main import register as _register
    _register()


def unregister():
    from .main import unregister as _unregister
    _unregister()


__all__ = ["register", "unregister"]
