"""Plug-ins that record agent activity in Verdictlog automatically.

- `verdictlog.integrations.langchain`: LangChain / LangGraph callback handler
- `verdictlog.integrations.mcp`: MCP recording proxy and MCP server
- `verdictlog.integrations.openai`: OpenAI Chat Completions wrapper
- `verdictlog.integrations.openai_agents`: OpenAI Agents SDK RunHooks
- `verdictlog.integrations.crewai`: CrewAI step/task callbacks and tool wrapper
- `verdictlog.integrations.fastapi`: FastAPI/Starlette middleware for HTTP tools

LangChain / MCP / Agents need extras where noted. OpenAI and CrewAI use the
versions your app already installs.
"""
