import java.util.*;
import java.util.function.Function;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.stream.Collectors;


public class Set_Praktika_4 {

    public static void main(String[] args) {
        System.out.println("=== Завдання 1: Моніторинг мережевого трафіку === - Set_Praktika_4.java:11");
        NetworkTrafficAnalyzer nta = new NetworkTrafficAnalyzer();
        nta.blacklisted.add(new IPAddress("10.0.0.66"));
        nta.suspiciousPatterns.add("UNION SELECT");
        nta.suspiciousPatterns.add("/admin");
        nta.suspiciousPatterns.add("../../../");

        nta.processRequest("192.168.0.10", "GET /index.html");
        nta.processRequest("192.168.0.11", "GET /admin");
        nta.processRequest("10.0.0.66", "GET /home");
        nta.processRequest("192.168.0.11", "GET /search?q=../..//");
        for (int i = 0; i < 5; i++) nta.processRequest("192.168.0.12", "GET /");

        System.out.println("isBlacklisted(10.0.0.66) = - Set_Praktika_4.java:24" + nta.isBlacklisted("10.0.0.66"));
        System.out.println("IP з високим навантаженням (>=3): - Set_Praktika_4.java:25" + nta.getHighLoadIps(3));

        System.out.println("\n=== Завдання 2: Дедуплікація даних === - Set_Praktika_4.java:27");
        DataDeduplication<String> dd = new DataDeduplication<>(Hasher.sha256OfString());
        dd.addElement("alpha");
        dd.addElement("beta");
        dd.addElement("alpha"); // дубль
        dd.addElement("gamma");
        List<String> incoming = List.of("beta", "delta", "beta", "alpha", "gamma", "gamma");
        Set<String> duplicates = dd.findDuplicates(incoming);
        System.out.println("Знайдені дублікати: - Set_Praktika_4.java:35" + duplicates);
        System.out.println("Групи дублікатів: - Set_Praktika_4.java:36");
        dd.getDuplicatedGroups().forEach((hash, group) ->
                System.out.println(hash.substring(0, 8) + "... > - Set_Praktika_4.java:38" + group));

        System.out.println("\n=== Завдання 3: Розподілена система кешування === - Set_Praktika_4.java:40");
        DistributedCache<String, String> cache =
                new DistributedCache<>(ConsistencyStrategy.SINGLE); // або REPLICATE_ALL
        cache.addNode(new CacheNode("N1"));
        cache.addNode(new CacheNode("N2"));
        cache.addNode(new CacheNode("N3"));

        cache.put("user:1", "Alice");
        cache.put("user:2", "Bob");
        cache.put("user:3", "Carol");

        System.out.println("get(user:2) > - Set_Praktika_4.java:51" + cache.get("user:2").orElse("<none>"));

        cache.addNode(new CacheNode("N4"));
        cache.rebalance();
        System.out.println("Після ребалансу get(user:1) > - Set_Praktika_4.java:55" + cache.get("user:1").orElse("<none>"));

        System.out.println("\nРозподіл ключів по вузлах: - Set_Praktika_4.java:57");
        for (CacheNode n : cache.getNodes()) {
            System.out.println(n.nodeId + "> - Set_Praktika_4.java:59" + n.keys);
        }
    }


    static final class IPAddress {
        private final String ip;

        public IPAddress(String ip) { this.ip = Objects.requireNonNull(ip).trim(); }

        public String value() { return ip; }

        @Override public boolean equals(Object o) {
            return (this == o) || (o instanceof IPAddress other && ip.equals(other.ip));
        }
        @Override public int hashCode() { return ip.hashCode(); }
        @Override public String toString() { return ip; }
    }

    static class NetworkTrafficAnalyzer {
        final Set<IPAddress> blacklisted = new HashSet<>();
        final Set<String> suspiciousPatterns = new HashSet<>();
        final Map<IPAddress, Integer> requestCount = new HashMap<>();

        public void processRequest(String ipAddress, String requestData) {
            IPAddress ip = new IPAddress(ipAddress);
            requestCount.merge(ip, 1, Integer::sum);

            // Демонстраційна реакція на "підозрілий" трафік
            for (String pattern : suspiciousPatterns) {
                if (requestData.contains(pattern)) {
                    // Наприклад, можна одразу блокувати IP
                    // blacklisted.add(ip);
                    break;
                }
            }
        }

        public boolean isBlacklisted(String ipAddress) {
            return blacklisted.contains(new IPAddress(ipAddress));
        }

        public Set<IPAddress> getHighLoadIps(int threshold) {
            return requestCount.entrySet().stream()
                    .filter(e -> e.getValue() >= threshold)
                    .map(Map.Entry::getKey)
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }
    }


    static class DataDeduplication<T> {
        private final Hasher<T> hasher;

        private final Map<String, T> uniqueByHash = new HashMap<>();
        private final Map<String, List<T>> groups = new HashMap<>();
        private long duplicatesFound = 0;

        public DataDeduplication(Hasher<T> hasher) {
            this.hasher = Objects.requireNonNull(hasher);
        }

        public void addElement(T element) {
            String hex = hasher.hex(element);
            groups.computeIfAbsent(hex, h -> new ArrayList<>()).add(element);
            if (uniqueByHash.putIfAbsent(hex, element) != null) {
                duplicatesFound++;
            }
        }

        public Set<T> findDuplicates(Collection<T> data) {
            Map<String, Integer> localCounts = new HashMap<>();
            Set<T> dups = new LinkedHashSet<>();
            for (T el : data) {
                String hex = hasher.hex(el);
                int c = localCounts.merge(hex, 1, Integer::sum);
                if (c >= 2) dups.add(el);
            }
            data.forEach(this::addElement);
            return dups;
        }

        public Map<String, List<T>> getDuplicatedGroups() {
            return groups.entrySet().stream()
                    .filter(e -> e.getValue().size() > 1)
                    .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
        }

        public long getDuplicatesFound() { return duplicatesFound; }
    }


    interface Hasher<T> {
        String hex(T value);
        static byte[] sha256(byte[] bytes) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                return md.digest(bytes);
            } catch (NoSuchAlgorithmException e) {
                throw new RuntimeException(e);
            }
        }
        static String toHex(byte[] bytes) {
            StringBuilder sb = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) sb.append(String.format("%02x", b));
            return sb.toString();
        }
        static Hasher<String> sha256OfString() {
            return s -> toHex(sha256(s.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        static Hasher<byte[]> sha256OfBytes() {
            return Hasher::toHex; // вже hex? Ні — див. фабрику нижче
        }
        static Hasher<byte[]> sha256Raw() {
            return bytes -> toHex(sha256(bytes));
        }
        static <T> Hasher<T> from(Function<T, byte[]> toBytes) {
            return t -> toHex(sha256(toBytes.apply(t)));
        }
    }


    enum ConsistencyStrategy { SINGLE, REPLICATE_ALL }

    static class CacheNode {
        final String nodeId;
        final Set<String> keys = new LinkedHashSet<>();
        final Map<String, Object> localCache = new HashMap<>();

        public CacheNode(String nodeId) { this.nodeId = nodeId; }

        @SuppressWarnings("unchecked")
        <K, V> void put(K key, V value) {
            localCache.put(String.valueOf(key), value);
            keys.add(String.valueOf(key));
        }

        @SuppressWarnings("unchecked")
        <K, V> Optional<V> get(K key) {
            return Optional.ofNullable((V) localCache.get(String.valueOf(key)));
        }

        @Override public String toString() { return nodeId; }
    }

    static class DistributedCache<K, V> {
        private final Set<CacheNode> nodes = new LinkedHashSet<>();
        private final Map<K, Set<CacheNode>> keyDistribution = new HashMap<>();
        private final ConsistencyStrategy strategy;

        public DistributedCache(ConsistencyStrategy strategy) {
            this.strategy = strategy;
        }

        public void addNode(CacheNode node) { nodes.add(node); }

        public Set<CacheNode> getNodes() { return Collections.unmodifiableSet(nodes); }

        private CacheNode primaryNodeFor(K key) {
            if (nodes.isEmpty()) throw new IllegalStateException("Немає вузлів у кластері");
            int idx = Math.floorMod(String.valueOf(key).hashCode(), nodes.size());
            int i = 0;
            for (CacheNode n : nodes) {
                if (i++ == idx) return n;
            }
            return nodes.iterator().next();
        }

        public void put(K key, V value) {
            switch (strategy) {
                case SINGLE: {
                    CacheNode p = primaryNodeFor(key);
                    p.put(key, value);
                    keyDistribution.put(key, Set.of(p));
                    break;
                }
                case REPLICATE_ALL: {
                    for (CacheNode n : nodes) n.put(key, value);
                    keyDistribution.put(key, new LinkedHashSet<>(nodes));
                    break;
                }
            }
        }

        public Optional<V> get(K key) {
            Set<CacheNode> owners = keyDistribution.get(key);
            if (owners == null || owners.isEmpty()) {
                return primaryNodeFor(key).get(key);
            }
            for (CacheNode n : owners) {
                Optional<V> v = n.get(key);
                if (v.isPresent()) return v;
            }
            for (CacheNode n : nodes) {
                Optional<V> v = n.get(key);
                if (v.isPresent()) return v;
            }
            return Optional.empty();
        }

        public void rebalance() {
            Map<K, V> snapshot = new LinkedHashMap<>();

            for (Map.Entry<K, Set<CacheNode>> e : keyDistribution.entrySet()) {
                K key = e.getKey();
                for (CacheNode n : e.getValue()) {
                    Optional<V> v = n.get(key);
                    if (v.isPresent()) { snapshot.put(key, v.get()); break; }
                }
            }

            for (CacheNode n : nodes) {
                n.keys.clear();
                n.localCache.clear();
            }
            keyDistribution.clear();

            for (Map.Entry<K, V> e : snapshot.entrySet()) {
                put(e.getKey(), e.getValue());
            }
        }
    }
}
