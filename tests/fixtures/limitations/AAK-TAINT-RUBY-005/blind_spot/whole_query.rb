require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    DB.execute(command)
  end
end
