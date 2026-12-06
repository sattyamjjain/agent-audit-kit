require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    uri = URI(command)
    uri.open.read
  end
end
