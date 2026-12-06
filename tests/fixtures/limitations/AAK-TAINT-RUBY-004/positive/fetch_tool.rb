require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    Net::HTTP.get(URI(command))
  end
end
