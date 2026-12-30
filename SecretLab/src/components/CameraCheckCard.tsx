import React, { useState } from 'react';
import { Camera, Loader2, ShieldAlert } from 'lucide-react';

type CameraState =
  | 'idle'
  | 'checking'
  | 'available'
  | 'no_camera'
  | 'permission_denied'
  | 'in_use'
  | 'unsupported'
  | 'error';

export function CameraCheckCard() {
  const [state, setState] = useState<CameraState>('idle');
  const [permissionState, setPermissionState] = useState<string>('not checked');
  const [deviceCount, setDeviceCount] = useState<number | null>(null);
  const [detail, setDetail] = useState<string>(
    'Camera access is never requested automatically. Click below only if you want to check browser camera availability.'
  );

  const checkDevicesOnly = async () => {
    setState('checking');
    if (
      typeof window === 'undefined' ||
      !window.isSecureContext ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.enumerateDevices !== 'function'
    ) {
      setState('unsupported');
      setPermissionState('unsupported');
      setDeviceCount(null);
      setDetail(
        'Browser media-device APIs are unavailable. Camera checks require a modern browser on localhost (127.0.0.1) or HTTPS.'
      );
      return;
    }

    try {
      if (navigator.permissions && typeof navigator.permissions.query === 'function') {
        try {
          const perm = await navigator.permissions.query({
            name: 'camera' as PermissionName,
          });
          setPermissionState(perm.state);
        } catch {
          setPermissionState('unknown');
        }
      }

      const devices = await navigator.mediaDevices.enumerateDevices();
      const videoInputs = devices.filter((d) => d.kind === 'videoinput');
      setDeviceCount(videoInputs.length);

      if (videoInputs.length === 0) {
        setState('no_camera');
        setDetail(
          'No video input device reported by the browser. Note: browsers may hide cameras until permission is granted, or no camera is passed through to this VM/browser.'
        );
      } else {
        setState('available');
        setDetail(
          `Browser reports ${videoInputs.length} video input device(s). No camera stream was opened or recorded.`
        );
      }
    } catch (err) {
      setState('error');
      setDetail(
        err instanceof Error
          ? `Could not query browser media devices: ${err.message}`
          : 'Could not query browser media devices.'
      );
    }
  };

  const testCameraPermission = async () => {
    setState('checking');
    if (
      typeof window === 'undefined' ||
      !window.isSecureContext ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== 'function'
    ) {
      setState('unsupported');
      setPermissionState('unsupported');
      setDetail(
        'This browser or insecure origin does not support getUserMedia camera permission checks.'
      );
      return;
    }

    let stream: MediaStream | null = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
      const tracks = stream.getVideoTracks();
      const label = tracks[0]?.label || 'Camera device';
      // Immediately release the camera; never record or upload frames
      stream.getTracks().forEach((t) => t.stop());
      stream = null;

      const devices = await navigator.mediaDevices.enumerateDevices();
      const videoInputs = devices.filter((d) => d.kind === 'videoinput');
      setDeviceCount(videoInputs.length);
      setPermissionState('granted');
      setState('available');
      setDetail(
        `Permission granted and "${label}" responded. The stream was immediately closed — nothing was recorded or uploaded.`
      );
    } catch (err) {
      if (stream) {
        stream.getTracks().forEach((t) => t.stop());
      }
      const name = err instanceof DOMException ? err.name : '';
      if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
        setPermissionState('denied');
        setState('permission_denied');
        setDetail(
          'Camera permission was denied by the browser or operating system. Allow camera access in your browser site settings if you want to verify it.'
        );
      } else if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
        setDeviceCount(0);
        setState('no_camera');
        setDetail(
          'No camera found. Inside VirtualBox/VMware, USB webcam passthrough must be enabled separately if you want a guest browser to see a laptop camera.'
        );
      } else if (name === 'NotReadableError' || name === 'TrackStartError') {
        setState('in_use');
        setDetail(
          'Camera is already in use by another application or locked by the operating system.'
        );
      } else {
        setState('error');
        setDetail(
          err instanceof Error
            ? `Camera check failed: ${err.message}`
            : 'Camera check failed unexpectedly.'
        );
      }
    }
  };

  const statusTone =
    state === 'available'
      ? 'text-[#3CC28A]'
      : state === 'checking'
        ? 'text-[#8B95A5]'
        : state === 'idle'
          ? 'text-[#8B95A5]'
          : 'text-[#D9A441]';

  const statusLabel: Record<CameraState, string> = {
    idle: 'NOT CHECKED',
    checking: 'CHECKING…',
    available: 'AVAILABLE',
    no_camera: 'NO CAMERA DETECTED',
    permission_denied: 'PERMISSION DENIED',
    in_use: 'CAMERA IN USE',
    unsupported: 'UNSUPPORTED BROWSER',
    error: 'CHECK FAILED',
  };

  return (
    <section className="bg-[#13171C] border border-[#232931] rounded-md p-4 space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Camera className="w-4 h-4 text-[#22A86E]" />
          <h2 className="text-sm font-semibold text-[#E6EAEF]">
            Browser Camera Check (Optional)
          </h2>
        </div>
        <span className={`text-xs font-mono font-medium ${statusTone}`}>
          {statusLabel[state]}
        </span>
      </div>

      <p className="text-xs text-[#8B95A5] leading-relaxed">{detail}</p>

      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 pt-2 border-t border-[#1E242B] text-xs">
        <div>
          <p className="text-[11px] text-[#6B7685]">Permission Status</p>
          <p className="font-mono text-[#E6EAEF]">{permissionState}</p>
        </div>
        <div>
          <p className="text-[11px] text-[#6B7685]">Video Inputs Seen</p>
          <p className="font-mono text-[#E6EAEF]">
            {deviceCount === null ? 'Not checked' : deviceCount}
          </p>
        </div>
        <div className="col-span-2 sm:col-span-1">
          <p className="text-[11px] text-[#6B7685]">Scope</p>
          <p className="font-mono text-[#C8D0DA]">Browser media API only</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => void checkDevicesOnly()}
          disabled={state === 'checking'}
          className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 border border-[#232931] rounded text-[#E6EAEF] flex items-center gap-1.5 transition-colors"
        >
          {state === 'checking' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
          <span>Check Device List</span>
        </button>
        <button
          type="button"
          onClick={() => void testCameraPermission()}
          disabled={state === 'checking'}
          className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 border border-[#22A86E]/50 rounded text-[#3CC28A] transition-colors"
        >
          Test Camera Permission
        </button>
      </div>

      <div className="flex items-start gap-2 text-[11px] text-[#6B7685] pt-1">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[#6B7685]" />
        <span>
          Separate from backend hardware inventory: browsers cannot inspect full physical laptop
          hardware directly, and Secret Lab never secretly activates, records, or uploads camera data.
        </span>
      </div>
    </section>
  );
}
