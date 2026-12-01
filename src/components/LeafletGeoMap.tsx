import { useEffect, useRef } from 'react';
import L from 'leaflet';
import { ExternalLink, MapPin } from 'lucide-react';

interface LeafletGeoMapProps {
  latitude: number | null;
  longitude: number | null;
  precisionRadiusKm: number | null;
  locationLabel: string;
  osmUrl: string | null;
  googleMapsUrl: string | null;
}

export function LeafletGeoMap({
  latitude,
  longitude,
  precisionRadiusKm,
  locationLabel,
  osmUrl,
  googleMapsUrl,
}: LeafletGeoMapProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const markerRef = useRef<L.CircleMarker | null>(null);
  const circleRef = useRef<L.Circle | null>(null);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: [20.5937, 78.9629],
      zoom: 2,
      zoomControl: true,
      attributionControl: true,
    });

    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    }).addTo(map);

    mapRef.current = map;

    return () => {
      map.remove();
      mapRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    if (markerRef.current) {
      map.removeLayer(markerRef.current);
      markerRef.current = null;
    }
    if (circleRef.current) {
      map.removeLayer(circleRef.current);
      circleRef.current = null;
    }

    if (latitude !== null && longitude !== null) {
      const radiusMeters = (precisionRadiusKm ?? 150) * 1000;
      const zoomLevel =
        (precisionRadiusKm ?? 150) <= 50
          ? 10
          : (precisionRadiusKm ?? 150) <= 250
          ? 7
          : (precisionRadiusKm ?? 150) <= 700
          ? 5
          : 4;

      circleRef.current = L.circle([latitude, longitude], {
        radius: radiusMeters,
        color: '#1d4ed8',
        weight: 1.5,
        fillColor: '#3b82f6',
        fillOpacity: 0.14,
      }).addTo(map);

      markerRef.current = L.circleMarker([latitude, longitude], {
        radius: 7,
        color: '#ffffff',
        weight: 2,
        fillColor: '#1d4ed8',
        fillOpacity: 1,
      })
        .bindPopup(
          `<div style="font-size:12px;"><strong>${locationLabel.replace(/[<>&"]/g, '')}</strong><br/>Approx. ${latitude.toFixed(4)}, ${longitude.toFixed(4)}</div>`
        )
        .addTo(map);

      map.flyTo([latitude, longitude], zoomLevel, { duration: 0.6 });
    }
  }, [latitude, longitude, precisionRadiusKm, locationLabel]);

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">Telecom Circle &amp; Regional Geolocation</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            {latitude !== null && longitude !== null
              ? `${locationLabel} · ${latitude.toFixed(4)}, ${longitude.toFixed(4)} (±${precisionRadiusKm ?? 150} km centroid)`
              : 'Analyze a phone number to plot approximate regional allocation'}
          </p>
        </div>
        {(osmUrl || googleMapsUrl) && (
          <div className="flex items-center gap-3 shrink-0">
            {osmUrl && (
              <a
                href={osmUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:text-blue-900 whitespace-nowrap"
              >
                <MapPin className="w-3.5 h-3.5" />
                OpenStreetMap
              </a>
            )}
            {googleMapsUrl && (
              <a
                href={googleMapsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Google Maps
              </a>
            )}
          </div>
        )}
      </div>
      <div ref={containerRef} className="w-full h-[320px] bg-slate-100" />
    </div>
  );
}
