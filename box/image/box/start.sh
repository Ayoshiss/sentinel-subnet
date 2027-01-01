#!/bin/sh
# Points Pi at the sealed AI, then starts bb. SEALED_AI = address, SEALED_AI_PASS = the local pass (never the Chutes key).
set -e
M1=deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE; M2=zai-org/GLM-5.2-TEE; M3=moonshotai/Kimi-K3.1-Pro-TEE
mkdir -p ~/.pi/agent ~/.bb ~/work
cat > ~/.pi/agent/models.json <<J
{"providers":{"sealed":{"baseUrl":"$SEALED_AI","api":"openai-completions","apiKey":"\$SEALED_AI_PASS","models":[
 {"id":"$M1","name":"DeepSeek V4.1 Flash (sealed)","reasoning":true,"input":["text","image"],"contextWindow":200000,"maxTokens":16000},
 {"id":"$M2","name":"GLM 5.2 (sealed)","reasoning":true,"contextWindow":200000,"maxTokens":16000},
 {"id":"$M3","name":"Kimi K3.1 Pro (sealed)","reasoning":true,"input":["text","image"],"contextWindow":200000,"maxTokens":16000}]}}}
J
echo "{\"defaultProvider\":\"sealed\",\"defaultModel\":\"$M1\",\"enableInstallTelemetry\":false}" > ~/.pi/agent/settings.json
cp /usr/local/share/box/AGENTS.md ~/.pi/agent/AGENTS.md
cd ~/work; [ -d .git ] || git init -q .
setup.sh > ~/.bb/setup.log 2>&1 &
exec "$@"
