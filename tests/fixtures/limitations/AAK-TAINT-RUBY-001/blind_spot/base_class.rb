require "mcp"

class BaseTool < MCP::Tool
end

class RunTool < BaseTool
  def self.call(command:, server_context:)
    system(command)
  end
end
