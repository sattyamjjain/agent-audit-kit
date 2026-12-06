<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $ch = curl_init();
        curl_setopt_array($ch, [CURLOPT_URL => $command]);
        curl_exec($ch);
        return 'ok';
    }
}
