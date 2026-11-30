# AFD Active/Active Setup and Test Guide

Nov 26, 2026 · @Sreenath

## 1. Production setup (active/active)

Put both regional frontend apps in one AFD origin group with equal priority and weight. These are recommended starting values.

| Setting | Value |
| --- | --- |
| Priority / weight (both origins) | 1 / 500 |
| Hostname and host header | Each app's own FQDN (or your custom domain if ACA requires it), not the revision label URL |
| Probe | HTTPS HEAD /health every 30 s |
| Sample size / successes required | 4 / 3 |
| Additional latency | 1000 ms for a roughly even split; about 50 ms to favor the faster region |
| Session affinity | Disabled |

Set the variables (RG, AFD, OG, EAST\_ORIGIN, CENTRAL\_FQDN) first.

```bash
az afd origin-group update -g $RG --profile-name $AFD \
  --origin-group-name $OG --enable-health-probe true \
  --probe-protocol Https --probe-path /health \
  --probe-request-type HEAD --probe-interval-in-seconds 30 \
  --sample-size 4 --successful-samples-required 3 \
  --additional-latency-in-milliseconds 1000

# add Central (skip if it already exists)
az afd origin create -g $RG --profile-name $AFD \
  --origin-group-name $OG --origin-name central \
  --host-name $CENTRAL_FQDN --origin-host-header $CENTRAL_FQDN \
  --priority 1 --weight 500 --http-port 80 --https-port 443 \
  --enabled-state Enabled --enforce-certificate-name-check true

# align the existing East origin
az afd origin update -g $RG --profile-name $AFD \
  --origin-group-name $OG --origin-name $EAST_ORIGIN \
  --priority 1 --weight 500
```

If AFD is managed in Bicep or Terraform, make these changes there so they are not overwritten.

## 2. Test with two container apps

Two separate Container Apps in one region can validate probes, load balancing, failover and failback.

### Step 1: Add test hooks to server.cjs

Place these before static, auth and catch-all routes.

```js
app.use((req, res, next) => {
  res.set('X-Instance', process.env.INSTANCE_NAME || 'unknown');
  next();
});

app.get('/health', (req, res) =>
  res.sendStatus(process.env.FORCE_UNHEALTHY === 'true' ? 503 : 200));
```

If ACA's own readiness probe uses /health, point it elsewhere for this test. Otherwise the failing revision never becomes ready.

### Step 2: Deploy two apps

Set RG, ENV, IMAGE and PORT first. A private registry also needs the registry options.

```bash
for X in a b; do
  az containerapp create -g $RG -n insights-$X \
    --environment $ENV --image $IMAGE \
    --ingress external --target-port $PORT --min-replicas 1 \
    --env-vars INSTANCE_NAME=$X FORCE_UNHEALTHY=false
done

A_FQDN=$(az containerapp show -g $RG -n insights-a \
  --query properties.configuration.ingress.fqdn -o tsv)
B_FQDN=$(az containerapp show -g $RG -n insights-b \
  --query properties.configuration.ingress.fqdn -o tsv)
```

### Step 3: Create a test Front Door

```bash
AFD=afd-insights-test
OG=og-test
EP=insights-test-ep   # pick a unique name

az afd profile create -g $RG --profile-name $AFD \
  --sku Standard_AzureFrontDoor
az afd endpoint create -g $RG --profile-name $AFD \
  --endpoint-name $EP --enabled-state Enabled
az afd origin-group create -g $RG --profile-name $AFD \
  --origin-group-name $OG --enable-health-probe \
  --probe-protocol Https --probe-path /health \
  --probe-request-type HEAD --probe-interval-in-seconds 30 \
  --sample-size 4 --successful-samples-required 3 \
  --additional-latency-in-milliseconds 1000

for PAIR in a:$A_FQDN b:$B_FQDN; do
  az afd origin create -g $RG --profile-name $AFD \
    --origin-group-name $OG --origin-name ${PAIR%%:*} \
    --host-name ${PAIR#*:} --origin-host-header ${PAIR#*:} \
    --priority 1 --weight 500 --http-port 80 --https-port 443 \
    --enabled-state Enabled --enforce-certificate-name-check true
done

az afd route create -g $RG --profile-name $AFD \
  --endpoint-name $EP --route-name default \
  --origin-group $OG --supported-protocols Http Https \
  --forwarding-protocol HttpsOnly --https-redirect Enabled \
  --link-to-default-domain Enabled

AFD_HOST=$(az afd endpoint show -g $RG --profile-name $AFD \
  --endpoint-name $EP --query hostName -o tsv)
```

Allow several minutes for the changes to propagate.

### Step 4: Check the split

You should see both a and b, though not necessarily 50/50.

```bash
for i in $(seq 40); do
  curl -sI https://$AFD_HOST/ | grep -i x-instance
done
```

### Step 5: Force a failure

This creates a new revision. In the portal, you can instead edit the container's environment variables and create a new revision.

```bash
az containerapp update -g $RG -n insights-a \
  --set-env-vars FORCE_UNHEALTHY=true

curl -i https://$A_FQDN/health   # expect 503
```

Wait a few minutes and repeat step 4. You should see only b.

### Step 6: Recover and repeat

```bash
az containerapp update -g $RG -n insights-a \
  --set-env-vars FORCE_UNHEALTHY=false
```

Confirm that a returns, then repeat steps 5 and 6 for insights-b.

### Step 7: Fail both

Set both to true. /health returns errors, but AFD should still send page requests to both apps. Set both back to false afterward.

### Not covered by this test

- Regional latency routing
- A real region outage
- Cross-region data behavior
- Apigee-to-BFF failover

### Alternative: reuse an idle container app

An unused Azure Container App in the test region can be updated by hand, with no pipeline change. Use it instead of creating two new apps.

1. Get the live test app's image and the idle app's revision mode.

```bash
IMAGE=$(az containerapp show -g $RG -n $LIVE_APP \
  --query "properties.template.containers[0].image" -o tsv)

az containerapp show -g $RG2 -n $IDLE_APP \
  --query "properties.configuration.activeRevisionsMode" -o tsv
```

2. Update the idle app. In Multiple revision mode, also move traffic to the new revision or its label.

```bash
az containerapp update -g $RG2 -n $IDLE_APP \
  --image $IMAGE --min-replicas 1 \
  --set-env-vars INSTANCE_NAME=b FORCE_UNHEALTHY=false
```

3. Compare environment variables, secrets and registry access with the live app. Confirm the idle app's /health returns 200.
4. Add it to the test AFD origin group alongside the live app, with priority 1, weight 500 and its own FQDN as host header.
5. Disable the idle app's ingress or make its /health fail. Wait a few minutes and confirm all traffic goes to the other app. Restore it, then repeat on the other side.

Before you start:

- The X-Instance header and FORCE\_UNHEALTHY work only if the image includes the code from step 1 of this section. Set INSTANCE\_NAME=a on the live app to label it.
- Without that code, disabling the AFD origin tests rerouting but not probe detection.
- Note the ingress settings before disabling ingress, so you can restore them.
- Make sure the idle app does not run background jobs against shared test data.

## 3. Apigee active/active (East and Central BFF)

Round robin across two TargetServers sends traffic to both regions. This assumes Apigee X or hybrid; Edge manages target servers differently.

### Step 1: Create the target servers

In each environment, starting with test, create bff-east and bff-central with that BFF's hostname, port 443 and SSL enabled (**Management → Environments → TargetServers**).

### Step 2: Update the TargetEndpoint

Replace the URL element with the block below and keep your existing base path.

```xml
<HTTPTargetConnection>
  <LoadBalancer>
    <Algorithm>RoundRobin</Algorithm>
    <Server name="bff-east"/>
    <Server name="bff-central"/>
    <MaxFailures>3</MaxFailures>
    <RetryEnabled>false</RetryEnabled>
    <ServerUnhealthyResponse>
      <ResponseCode>502</ResponseCode>
      <ResponseCode>503</ResponseCode>
      <ResponseCode>504</ResponseCode>
    </ServerUnhealthyResponse>
  </LoadBalancer>
  <Path>/your/base/path</Path>
  <HealthMonitor>
    <IsEnabled>true</IsEnabled>
    <IntervalInSec>15</IntervalInSec>
    <HTTPMonitor>
      <Request>
        <ConnectTimeoutInSec>5</ConnectTimeoutInSec>
        <SocketReadTimeoutInSec>5</SocketReadTimeoutInSec>
        <Port>443</Port>
        <Verb>GET</Verb>
        <Path>/health</Path>
      </Request>
      <SuccessResponse>
        <ResponseCode>200</ResponseCode>
      </SuccessResponse>
    </HTTPMonitor>
  </HealthMonitor>
</HTTPTargetConnection>
```

For an explicit, adjustable 50/50 split, replace the algorithm and server lines with these:

```xml
<Algorithm>Weighted</Algorithm>
<Server name="bff-east"><Weight>1</Weight></Server>
<Server name="bff-central"><Weight>1</Weight></Server>
```

### Step 3: Deploy and test

1. Confirm neither server is marked as fallback and both TargetServers are enabled.
2. Send a batch of requests and check that both BFF apps log traffic.
3. Stop one BFF and confirm traffic moves to the other.
4. Restore it, confirm it receives traffic again, then repeat for the other region.

### Watch for

- Retries are disabled to avoid duplicate writes, so a few requests may fail before a bad region is removed.
- ACA routes by hostname. For ACA 404s or TLS errors, check the Host header and SNI sent to each target.
- Central needs the same auth settings, secrets and network allow rules for Apigee.
- The BFF /health endpoint must be reachable by the monitor without a token.
- Round robin can send an East frontend to the Central BFF, so check the added latency.
- Check Redis invalidation, Cosmos write regions, duplicate background processing and any in-memory session state.

Sources: [Apigee load balancing across backend servers](https://docs.cloud.google.com/apigee/docs/api-platform/deploy/ui-target-servers), [Apigee MaxFailures antipattern](https://docs.cloud.google.com/apigee/docs/api-platform/antipatterns/load-balancing-maxfailures?authuser=2)

## 4. Before go-live

- [ ] /health needs no auth, answers HEAD, and fails only for problems that switching regions would fix
- [ ] Pipeline uses the label URL only for the pre-swap check; AFD points at the production hostname
- [ ] Regions are deployed one at a time; drain a region first for breaking changes
- [ ] Old Vite hashed assets stay available, so mixed-version requests do not return 404
- [ ] Each region can scale to carry 100% of the load
- [ ] Apigee balances and fails over between both BFF APIs (the frontend probe does not detect a BFF outage)
- [ ] Cosmos write regions, Redis invalidation across regions and Change Feed duplicate processing are reviewed
- [ ] Alerts are set on origin health
- [ ] A failover and failback drill is run in a two-region environment

## 5. DR scope and risks

DR currently covers only the API, so a full East outage could still stop the application. The AFD steps above configure routing but do not make the other resources DR-ready. The replication state of the resources below has not been verified.

| Resource not covered | Risk if East is unavailable | Action to consider |
| --- | --- | --- |
| Cosmos DB | Reads or writes fail if there is no replica or write failover in Central | Confirm regions, failover method and data-loss tolerance |
| Redis | Cache errors, extra database load, or stale data between regions | Confirm a Central cache and that the API tolerates cache loss |
| App Configuration | Central apps cannot start or refresh settings | Check replicas and client failover |
| Key Vault and secrets | Central apps cannot read secrets or certificates | Confirm access and secret parity from Central |
| Container registry | Central cannot pull images when scaling or deploying | Check geo-replication |
| Apigee runtime | No API traffic if the runtime depends only on East | Confirm its regional deployment |
| Ping and other identity services | Users cannot sign in or tokens cannot be validated | Confirm regional resilience with the owning team |
| Snowflake and external services | Dependent features fail or show old data | Confirm failover plans and expected degraded behavior |
| Background workers and Change Feed | Processing stops or runs twice | Define takeover and make processing idempotent |
| Monitoring and pipeline | An outage goes unseen or fixes cannot be deployed | Check alerting and Harness delegates outside East |

### Decisions needed

- [ ] Agree RTO and RPO
- [ ] Name an owner for each risk
- [ ] Decide for each resource whether to add it to DR or accept the risk
- [ ] Record who approved the accepted risks
