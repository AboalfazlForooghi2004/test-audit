"""Module entry point so ``python -m audit`` runs the audit.

This delegates to :func:`audit.orchestrator.main`, which builds the
configuration, configures logging, drives the interactive GitLab-issue prompt,
and runs the orchestrator — equivalent to the original ``python monitor.py``
invocation. No work is performed at import time; ``main()`` runs only when this
module is executed as a script.
"""

from audit.orchestrator import main

if __name__ == "__main__":
    main()
